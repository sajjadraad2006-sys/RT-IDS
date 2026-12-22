"""Deterministic Zero-Training-Data OT/ICS Suricata Signature & Allowlist Engine.

Solves PLC/ICS data scarcity with TWO complementary zero-training-data layers:
1. ``OTSignatureMatcher``: loads metadata directly from ``data/rules/cyberguard_ot_ics.rules``
   AND executes real L4 payload matching offline on Windows/Linux (no Suricata install needed!)
   for S7comm, S7comm-Plus, Modbus/TCP, DNP3, EtherNet/IP CIP, IEC-60870-5-104, BACnet/IP,
   Omron FINS, and HMI Web Tier attacks (SQLi, XSS, Path Traversal).
2. ``OTAllowlistPolicy``: deterministic Purdue/PLC baseline allowlist enforcing:
   - Who may talk to a PLC/RTU/IED (``UNAUTHORIZED_CLIENT``)
   - Which OT ports are permitted (``UNAUTHORIZED_PROTOCOL_PORT``)
   - Who may send write operations (``UNAUTHORIZED_WRITE``)
   - Who may send dangerous control/download/stop/reset commands (``UNAUTHORIZED_CONTROL_CMD``)
   - Function-code baseline violations when learned from benign traffic (``NOVEL_FUNCTION_CODE``)

Also emits Suricata EVE JSON-compatible alerts (``event_type="alert"`` with validated
``mitre_technique_id`` / ``mitre_tactic_id`` metadata) that flow directly into CyberGuard.
"""
from __future__ import annotations

import collections
import dataclasses
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from ..config import BASE_DIR
from ..detection.features import ICS_OT_PORTS
from ..detection.live_sniffer import parse_ot_payload

DEFAULT_RULES_PATH = BASE_DIR / "data" / "rules" / "cyberguard_ot_ics.rules"
DEFAULT_ALLOWLIST_PATH = BASE_DIR / "data" / "rules" / "ot_allowlist.json"
ALLOWLIST_SCHEMA_VERSION = "cyberguard-ot-allowlist-v1"

# Function codes classified as high-impact PLC control / download / restart / stop
_S7_CTRL_FCS = frozenset({0x1A, 0x1B, 0x1C, 0x28, 0x29})
_DNP3_CTRL_FCS = frozenset({0x0D, 0x0E, 0x12, 0x15})
_CIP_CTRL_SVCS = frozenset({0x05, 0x06, 0x07, 0x09})  # Reset, Start, Stop, Delete
_IEC104_CTRL_TYPES = frozenset({103, 105, 110, 111, 112, 113})
_BACNET_CTRL_SVCS = frozenset({0x11, 0x14})
_FINS_CTRL_CMDS = frozenset({0x0401, 0x0402, 0x2301, 0x2302})
_MODBUS_CTRL_FCS = frozenset({0x08})  # Diagnostics / Force Listen-Only

_SQLI_RE = re.compile(
    rb"(?:union\s+(?:all\s+)?select|'\s*or\s+['\d]+\s*=\s*['\d]+|drop\s+table|;\s*--|waitfor\s+delay|sleep\s*\()",
    re.IGNORECASE,
)
_XSS_RE = re.compile(
    rb"(?:<script\b|javascript:|onerror\s*=|onload\s*=|document\.cookie)",
    re.IGNORECASE,
)
_TRAVERSAL_RE = re.compile(
    rb"(?:\.\.[\/\\]|\/etc\/passwd|win\.ini|\.env\b)",
    re.IGNORECASE,
)
_CMDI_RE = re.compile(
    rb"(?:;\s*(?:id|whoami|uname|cat\s+\/|wget\s+http|curl\s+http)|\/bin\/(?:ba)?sh\b|cmd\.exe\b|powershell(?:\.exe)?\s+-|(?:system|passthru|shell_exec)\s*\()",
    re.IGNORECASE,
)

_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_MSG_RE = re.compile(r'\bmsg\s*:\s*"([^"]+)"\s*;')
_META_RE = re.compile(r"\bmetadata\s*:\s*([^;]+);")
_KV_RE = re.compile(r"^\s*([a-zA-Z0-9_]+)\s+(.+?)\s*$")


@dataclasses.dataclass(frozen=True)
class OTSignatureRule:
    sid: int
    msg: str
    protocol: str
    severity: str
    mitre_technique_id: str
    mitre_tactic_id: str
    raw_rule: str
    audit_only: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sid": self.sid,
            "msg": self.msg,
            "protocol": self.protocol,
            "severity": self.severity,
            "audit_only": self.audit_only,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_tactic_id": self.mitre_tactic_id,
        }


def load_suricata_ot_rules(rules_path: Path | None = None) -> Dict[int, OTSignatureRule]:
    """Parse rule metadata from a Suricata ``.rules`` file."""
    path = Path(rules_path or DEFAULT_RULES_PATH)
    rules: Dict[int, OTSignatureRule] = {}
    if not path.exists():
        return rules
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        sm = _SID_RE.search(s)
        mm = _MSG_RE.search(s)
        if not sm or not mm:
            continue
        sid = int(sm.group(1))
        meta_map: Dict[str, str] = {}
        mt = _META_RE.search(s)
        if mt:
            for item in mt.group(1).split(","):
                km = _KV_RE.match(item)
                if km:
                    meta_map[km.group(1).lower()] = km.group(2).strip()
        sev = meta_map.get("severity", "medium").lower()
        audit_only = meta_map.get("audit_only", "").lower() in ("true", "1", "yes") or sev == "info"
        rules[sid] = OTSignatureRule(
            sid=sid,
            msg=mm.group(1),
            protocol=meta_map.get("protocol", "unknown"),
            severity=sev,
            mitre_technique_id=meta_map.get("mitre_technique_id", ""),
            mitre_tactic_id=meta_map.get("mitre_tactic_id", ""),
            raw_rule=s,
            audit_only=audit_only,
        )
    return rules


def _severity_num(sev: str) -> int:
    s = sev.lower()
    if s == "critical":
        return 1
    if s == "high":
        return 2
    if s == "medium":
        return 3
    return 4


def _make_eve_alert(
    *,
    sid: int,
    msg: str,
    severity: str,
    mitre_technique_id: str,
    mitre_tactic_id: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    proto: str,
    app_proto: str,
    category: str = "OT/ICS Policy or Signature Violation",
    ts_epoch: float | None = None,
    detail: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    dt = datetime.fromtimestamp(ts_epoch if ts_epoch is not None else datetime.now(timezone.utc).timestamp(), tz=timezone.utc)
    meta: Dict[str, Any] = {"created_by": ["cyberguard_ot"]}
    if mitre_technique_id:
        meta["mitre_technique_id"] = [mitre_technique_id]
    if mitre_tactic_id:
        meta["mitre_tactic_id"] = [mitre_tactic_id]
    out: Dict[str, Any] = {
        "timestamp": dt.isoformat(),
        "event_type": "alert",
        "src_ip": str(src_ip),
        "src_port": int(src_port),
        "dest_ip": str(dst_ip),
        "dest_port": int(dst_port),
        "proto": str(proto).upper(),
        "app_proto": str(app_proto),
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": int(sid),
            "rev": 1,
            "signature": msg,
            "category": category,
            "severity": _severity_num(severity),
            "metadata": meta,
        },
        "cyberguard_ot": {
            "severity": severity,
            "protocol": app_proto,
            **(detail or {}),
        },
    }
    return out


def _is_s7_password_auth(dst_port: int, payload: bytes) -> bool:
    """Detect S7comm Userdata (0x07) Security group (0x45) PLC Password subfunction (0x01)."""
    return (
        int(dst_port) == 102
        and len(payload) >= 24
        and payload[0:2] == b"\x03\x00"
        and payload[7] == 0x32
        and payload[8] == 0x07
        and payload[21:24] == b"\x11\x45\x01"
    )


class OTSignatureMatcher:
    """Built-in payload & lightweight stateful matcher mirroring ``cyberguard_ot_ics.rules``."""

    def __init__(
        self,
        rules_path: Path | None = None,
        *,
        track_state: bool = True,
        portscan_min_ports: int = 8,
        portscan_window_sec: float = 10.0,
        flood_pps_threshold: int = 320,
        max_tracked_hosts: int = 10_000,
    ) -> None:
        self.rules_path = Path(rules_path or DEFAULT_RULES_PATH)
        self.rules = load_suricata_ot_rules(self.rules_path)
        self.track_state = bool(track_state)
        self.portscan_min_ports = int(portscan_min_ports)
        self.portscan_window_sec = float(portscan_window_sec)
        self.flood_pps_threshold = int(flood_pps_threshold)
        self.max_tracked_hosts = int(max_tracked_hosts)
        self.reset_state()

    def reset_state(self) -> None:
        self._syn_windows: collections.OrderedDict[Tuple[str, str], Deque[Tuple[float, int]]] = collections.OrderedDict()
        self._syn_cooldown: Dict[Tuple[str, str], float] = {}
        self._flood_windows: collections.OrderedDict[Tuple[str, str, int], Deque[float]] = collections.OrderedDict()
        self._flood_cooldown: Dict[Tuple[str, str, int], float] = {}

    def _emit(
        self,
        sid: int,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        ts_epoch: float | None = None,
        detail: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        rule = self.rules.get(sid)
        audit_only = rule.audit_only if rule else False
        return _make_eve_alert(
            sid=sid,
            msg=rule.msg if rule else f"CyberGuard OT Signature SID {sid}",
            severity=rule.severity if rule else "high",
            mitre_technique_id=rule.mitre_technique_id if rule else "",
            mitre_tactic_id=rule.mitre_tactic_id if rule else "",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            app_proto=rule.protocol if rule else "unknown",
            category="OT Write Audit (pair with Allowlist)" if audit_only else "OT/ICS Policy or Signature Violation",
            ts_epoch=ts_epoch,
            detail={"audit_only": audit_only, **(detail or {})},
        )

    def _update_stateful_rules(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        tcp_flags: int,
        ts_epoch: float | None,
    ) -> List[Dict[str, Any]]:
        if not self.track_state or proto.upper() != "TCP":
            return []
        now = float(ts_epoch) if ts_epoch is not None else datetime.now(timezone.utc).timestamp()
        hits: List[Dict[str, Any]] = []
        dp = int(dst_port)
        sp = int(src_port)

        # SID 9800037: Multi-port TCP SYN reconnaissance sweep touching >=1 OT port
        if (tcp_flags & 0x02) and not (tcp_flags & 0x10):
            skey = (src_ip, dst_ip)
            sq = self._syn_windows.get(skey)
            if sq is None:
                sq = collections.deque()
                self._syn_windows[skey] = sq
                while len(self._syn_windows) > self.max_tracked_hosts:
                    evicted, _ = self._syn_windows.popitem(last=False)
                    self._syn_cooldown.pop(evicted, None)
            else:
                self._syn_windows.move_to_end(skey)
            cutoff = now - self.portscan_window_sec
            while sq and sq[0][0] < cutoff:
                sq.popleft()
            sq.append((now, dp))
            unique_ports = {p for _, p in sq}
            if len(unique_ports) >= self.portscan_min_ports and (unique_ports & ICS_OT_PORTS):
                if (now - self._syn_cooldown.get(skey, -1e9)) >= self.portscan_window_sec:
                    self._syn_cooldown[skey] = now
                    hits.append(
                        self._emit(
                            9800037,
                            src_ip,
                            dst_ip,
                            sp,
                            dp,
                            proto,
                            now,
                            {"unique_dst_ports": len(unique_ports), "ot_ports_hit": sorted(unique_ports & ICS_OT_PORTS)},
                        )
                    )

        # SID 9800039: High-rate OT request flood / polling DoS (1-second sliding window)
        if dp in ICS_OT_PORTS and self.flood_pps_threshold > 0:
            fkey = (src_ip, dst_ip, dp)
            fq = self._flood_windows.get(fkey)
            if fq is None:
                fq = collections.deque()
                self._flood_windows[fkey] = fq
                while len(self._flood_windows) > self.max_tracked_hosts:
                    evicted, _ = self._flood_windows.popitem(last=False)
                    self._flood_cooldown.pop(evicted, None)
            else:
                self._flood_windows.move_to_end(fkey)
            cutoff = now - 1.0
            while fq and fq[0] < cutoff:
                fq.popleft()
            fq.append(now)
            if len(fq) >= self.flood_pps_threshold and (now - self._flood_cooldown.get(fkey, -1e9)) >= 1.0:
                self._flood_cooldown[fkey] = now
                hits.append(
                    self._emit(
                        9800039,
                        src_ip,
                        dst_ip,
                        sp,
                        dp,
                        proto,
                        now,
                        {"req_pkts_per_sec": len(fq), "threshold": self.flood_pps_threshold},
                    )
                )

        return hits

    def match_packet(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        payload: bytes,
        ts_epoch: float | None = None,
        tcp_flags: int = 0,
    ) -> List[Dict[str, Any]]:
        """Match a single L4 packet payload (plus optional stateful SYN/flood tracking)."""
        hits: List[Dict[str, Any]] = self._update_stateful_rules(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            tcp_flags=int(tcp_flags),
            ts_epoch=ts_epoch,
        )
        if not payload:
            return hits
        dp = int(dst_port)
        sp = int(src_port)
        fc, is_read, is_write = parse_ot_payload(sp, dp, payload)
        detail = {"func_code": fc, "is_read": is_read, "is_write": is_write}

        # Only fire server-bound request rules (dst_port is the PLC/HMI service port)
        # 1. S7comm Classic (0x32) & S7comm-Plus (0x72) on TCP/102
        if dp == 102 and payload[0:2] == b"\x03\x00" and len(payload) >= 16:
            if _is_s7_password_auth(dp, payload):
                hits.append(self._emit(9800038, src_ip, dst_ip, sp, dp, proto, ts_epoch, {**detail, "s7_userdata": "0x45/0x01"}))
            elif payload[7] == 0x32 and fc is not None:
                s7_sid = {
                    0x29: 9800001,
                    0x28: 9800002,
                    0x1A: 9800003,
                    0x1B: 9800004,
                    0x1C: 9800005,
                    0x1D: 9800006,
                    0x05: 9800007,
                }.get(fc)
                if s7_sid:
                    hits.append(self._emit(s7_sid, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif payload[7] == 0x72 and fc is not None:
                if fc == 0x0542:
                    hits.append(self._emit(9800008, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
                elif fc in (0x04CA, 0x04D4, 0x04F2):
                    hits.append(self._emit(9800009, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))

        # 2. Modbus/TCP (TCP/502)
        elif dp == 502 and len(payload) >= 8 and payload[2:4] == b"\x00\x00" and fc is not None:
            unit_id = payload[6]
            mb_sid = {
                0x05: 9800010,
                0x06: 9800011,
                0x08: 9800012,
                0x0F: 9800013,
                0x10: 9800014,
                0x16: 9800015,
                0x2B: 9800017,
            }.get(fc)
            if mb_sid:
                hits.append(self._emit(mb_sid, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            if unit_id == 0x00 and is_write:
                hits.append(self._emit(9800016, src_ip, dst_ip, sp, dp, proto, ts_epoch, {**detail, "unit_id": 0}))

        # 3. DNP3 (TCP/20000)
        elif dp == 20000 and len(payload) >= 13 and payload[0:2] == b"\x05\x64" and fc is not None:
            dnp_sid = {0x0D: 9800018, 0x0E: 9800019, 0x12: 9800020, 0x15: 9800021}.get(fc)
            if dnp_sid:
                hits.append(self._emit(dnp_sid, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif fc in (0x03, 0x04, 0x05, 0x06):
                hits.append(self._emit(9800022, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))

        # 4. EtherNet/IP & CIP (TCP/44818)
        elif dp == 44818 and len(payload) >= 24 and fc is not None:
            if fc == 0x0063:
                hits.append(self._emit(9800023, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif (fc & 0xF000) == 0x1000:
                svc = fc & 0x0FFF
                if svc in (0x4D, 0x4E, 0x53):
                    hits.append(self._emit(9800024, src_ip, dst_ip, sp, dp, proto, ts_epoch, {**detail, "cip_service": svc}))
                elif svc in _CIP_CTRL_SVCS:
                    hits.append(self._emit(9800025, src_ip, dst_ip, sp, dp, proto, ts_epoch, {**detail, "cip_service": svc}))

        # 5. IEC 60870-5-104 (TCP/2404)
        elif dp == 2404 and len(payload) >= 7 and payload[0] == 0x68 and fc is not None and fc < 0x100:
            if fc in (45, 46, 47):
                hits.append(self._emit(9800026, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif fc in (48, 49, 50):
                hits.append(self._emit(9800027, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif fc == 105:
                hits.append(self._emit(9800028, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif fc in (103, 110, 111, 112, 113):
                hits.append(self._emit(9800029, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))

        # 6. BACnet/IP (UDP/47808)
        elif dp == 47808 and len(payload) >= 10 and payload[0] == 0x81 and fc is not None:
            if fc in (0x0F, 0x10):
                hits.append(self._emit(9800030, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif fc in _BACNET_CTRL_SVCS:
                hits.append(self._emit(9800031, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))

        # 7. Omron FINS/TCP (TCP/9600)
        elif dp == 9600 and len(payload) >= 28 and payload[0:4] == b"FINS" and fc is not None:
            if fc == 0x0102:
                hits.append(self._emit(9800032, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))
            elif fc in _FINS_CTRL_CMDS:
                hits.append(self._emit(9800033, src_ip, dst_ip, sp, dp, proto, ts_epoch, detail))

        # 8. HMI / SCADA Web Tier payloads (SQLi, XSS, Path Traversal)
        if proto.upper() == "TCP" and (
            dp in (80, 443, 8000, 8080, 8081, 8443, 8888)
            or payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD "))
        ):
            if _SQLI_RE.search(payload):
                hits.append(self._emit(9800034, src_ip, dst_ip, sp, dp, proto, ts_epoch, {"vector": "sqli"}))
            if _XSS_RE.search(payload):
                hits.append(self._emit(9800035, src_ip, dst_ip, sp, dp, proto, ts_epoch, {"vector": "xss"}))
            if _TRAVERSAL_RE.search(payload):
                hits.append(self._emit(9800036, src_ip, dst_ip, sp, dp, proto, ts_epoch, {"vector": "path_traversal"}))
            if _CMDI_RE.search(payload):
                hits.append(self._emit(9800040, src_ip, dst_ip, sp, dp, proto, ts_epoch, {"vector": "cmd_injection"}))

        return hits


def _is_control_command(src_port: int, dst_port: int, fc: Optional[int], payload: bytes) -> bool:
    if _is_s7_password_auth(dst_port, payload):
        return True
    if fc is None:
        return False
    dp = int(dst_port)
    if dp == 102 and len(payload) >= 8 and payload[7] == 0x32:
        return fc in _S7_CTRL_FCS
    if dp == 502:
        return fc in _MODBUS_CTRL_FCS
    if dp == 20000:
        return fc in _DNP3_CTRL_FCS
    if dp == 44818 and (fc & 0xF000) == 0x1000:
        return (fc & 0x0FFF) in _CIP_CTRL_SVCS
    if dp == 2404 and fc < 0x100:
        return fc in _IEC104_CTRL_TYPES
    if dp == 47808:
        return fc in _BACNET_CTRL_SVCS
    if dp == 9600:
        return fc in _FINS_CTRL_CMDS
    return False


@dataclasses.dataclass
class OTAssetPolicy:
    ip: str
    name: str = ""
    role: str = "plc"
    allowed_ports: Set[int] = dataclasses.field(default_factory=set)
    allowed_clients: Set[str] = dataclasses.field(default_factory=set)
    allowed_write_clients: Set[str] = dataclasses.field(default_factory=set)
    allowed_control_clients: Set[str] = dataclasses.field(default_factory=set)
    allowed_fcs_by_client: Dict[str, Set[int]] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "name": self.name,
            "role": self.role,
            "allowed_ports": sorted(int(p) for p in self.allowed_ports),
            "allowed_clients": sorted(self.allowed_clients),
            "allowed_write_clients": sorted(self.allowed_write_clients),
            "allowed_control_clients": sorted(self.allowed_control_clients),
            "allowed_fcs_by_client": {
                k: sorted(int(fc) for fc in v) for k, v in sorted(self.allowed_fcs_by_client.items())
            },
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OTAssetPolicy":
        return cls(
            ip=str(data["ip"]).strip(),
            name=str(data.get("name", "")).strip(),
            role=str(data.get("role", "plc")).strip().lower() or "plc",
            allowed_ports={int(p) for p in data.get("allowed_ports", [])},
            allowed_clients={str(ip).strip() for ip in data.get("allowed_clients", []) if str(ip).strip()},
            allowed_write_clients={str(ip).strip() for ip in data.get("allowed_write_clients", []) if str(ip).strip()},
            allowed_control_clients={str(ip).strip() for ip in data.get("allowed_control_clients", []) if str(ip).strip()},
            allowed_fcs_by_client={
                str(k).strip(): {int(fc) for fc in v}
                for k, v in (data.get("allowed_fcs_by_client") or {}).items()
            },
        )


class OTAllowlistPolicy:
    """Deterministic PLC/RTU baseline allowlist requiring zero attack training data."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        default_deny_unknown_clients: bool = True,
        assets: Optional[List[OTAssetPolicy]] = None,
    ) -> None:
        self.enabled = bool(enabled)
        self.default_deny_unknown_clients = bool(default_deny_unknown_clients)
        self.assets: Dict[str, OTAssetPolicy] = {a.ip: a for a in (assets or [])}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": ALLOWLIST_SCHEMA_VERSION,
            "enabled": self.enabled,
            "default_deny_unknown_clients": self.default_deny_unknown_clients,
            "assets": [a.to_dict() for _, a in sorted(self.assets.items())],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OTAllowlistPolicy":
        assets = [OTAssetPolicy.from_dict(a) for a in data.get("assets", [])]
        return cls(
            enabled=bool(data.get("enabled", False)),
            default_deny_unknown_clients=bool(data.get("default_deny_unknown_clients", True)),
            assets=assets,
        )

    def save(self, path: Path | None = None) -> Path:
        target = Path(path or DEFAULT_ALLOWLIST_PATH)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: Path | None = None) -> "OTAllowlistPolicy":
        target = Path(path or DEFAULT_ALLOWLIST_PATH)
        if not target.exists():
            return cls(enabled=False)
        return cls.from_dict(json.loads(target.read_text(encoding="utf-8")))

    def evaluate_packet(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str = "TCP",
        payload: bytes = b"",
        ts_epoch: float | None = None,
    ) -> List[Dict[str, Any]]:
        """Check one packet against the deterministic OT allowlist."""
        if not self.enabled or dst_ip not in self.assets:
            return []
        asset = self.assets[dst_ip]
        dp = int(dst_port)
        sp = int(src_port)
        violations: List[Dict[str, Any]] = []

        if asset.allowed_ports and dp not in asset.allowed_ports:
            violations.append(_make_eve_alert(
                sid=9800090,
                msg=f"OT Allowlist Violation: UNAUTHORIZED_PROTOCOL_PORT ({src_ip} -> {dst_ip}:{dp})",
                severity="high",
                mitre_technique_id="T0846",
                mitre_tactic_id="TA0102",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sp,
                dst_port=dp,
                proto=proto,
                app_proto="ot_allowlist",
                category="OT Allowlist Violation",
                ts_epoch=ts_epoch,
                detail={"violation": "UNAUTHORIZED_PROTOCOL_PORT", "asset": asset.name or asset.ip},
            ))

        if self.default_deny_unknown_clients and asset.allowed_clients and src_ip not in asset.allowed_clients:
            violations.append(_make_eve_alert(
                sid=9800091,
                msg=f"OT Allowlist Violation: UNAUTHORIZED_CLIENT ({src_ip} -> {dst_ip}:{dp})",
                severity="critical",
                mitre_technique_id="T0886",
                mitre_tactic_id="TA0109",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sp,
                dst_port=dp,
                proto=proto,
                app_proto="ot_allowlist",
                category="OT Allowlist Violation",
                ts_epoch=ts_epoch,
                detail={"violation": "UNAUTHORIZED_CLIENT", "asset": asset.name or asset.ip},
            ))

        if payload:
            fc, is_read, is_write = parse_ot_payload(sp, dp, payload)
            if _is_control_command(sp, dp, fc, payload) and src_ip not in asset.allowed_control_clients:
                violations.append(_make_eve_alert(
                    sid=9800092,
                    msg=f"OT Allowlist Violation: UNAUTHORIZED_CONTROL_CMD (fc={fc}, {src_ip} -> {dst_ip}:{dp})",
                    severity="critical",
                    mitre_technique_id="T0816",
                    mitre_tactic_id="TA0105",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=sp,
                    dst_port=dp,
                    proto=proto,
                    app_proto="ot_allowlist",
                    category="OT Allowlist Violation",
                    ts_epoch=ts_epoch,
                    detail={"violation": "UNAUTHORIZED_CONTROL_CMD", "func_code": fc, "asset": asset.name or asset.ip},
                ))
            elif is_write and src_ip not in asset.allowed_write_clients:
                violations.append(_make_eve_alert(
                    sid=9800093,
                    msg=f"OT Allowlist Violation: UNAUTHORIZED_WRITE (fc={fc}, {src_ip} -> {dst_ip}:{dp})",
                    severity="critical",
                    mitre_technique_id="T0855",
                    mitre_tactic_id="TA0106",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=sp,
                    dst_port=dp,
                    proto=proto,
                    app_proto="ot_allowlist",
                    category="OT Allowlist Violation",
                    ts_epoch=ts_epoch,
                    detail={"violation": "UNAUTHORIZED_WRITE", "func_code": fc, "asset": asset.name or asset.ip},
                ))

            allowed_fcs = asset.allowed_fcs_by_client.get(src_ip)
            if fc is not None and allowed_fcs is not None and fc not in allowed_fcs:
                violations.append(_make_eve_alert(
                    sid=9800094,
                    msg=f"OT Allowlist Violation: NOVEL_FUNCTION_CODE (fc={fc}, {src_ip} -> {dst_ip}:{dp})",
                    severity="high",
                    mitre_technique_id="T0855",
                    mitre_tactic_id="TA0106",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=sp,
                    dst_port=dp,
                    proto=proto,
                    app_proto="ot_allowlist",
                    category="OT Allowlist Violation",
                    ts_epoch=ts_epoch,
                    detail={"violation": "NOVEL_FUNCTION_CODE", "func_code": fc, "asset": asset.name or asset.ip},
                ))
        return violations

    def evaluate_flow(self, flow: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Check a flow record (without raw L4 payload) against the OT allowlist."""
        if not self.enabled:
            return []
        dst_ip = str(flow.get("dst_ip", "")).strip()
        src_ip = str(flow.get("src_ip", "")).strip()
        if not dst_ip or dst_ip not in self.assets:
            return []
        try:
            sp = int(float(flow.get("src_port") or 0))
            dp = int(float(flow.get("dst_port") or flow.get("Destination Port") or 0))
        except (TypeError, ValueError):
            return []
        proto = str(flow.get("proto") or flow.get("protocol") or "TCP")
        hits = self.evaluate_packet(src_ip=src_ip, dst_ip=dst_ip, src_port=sp, dst_port=dp, proto=proto)
        try:
            write_ratio = float(flow.get("ics_write_vs_read_ratio") or 0.0)
        except (TypeError, ValueError):
            write_ratio = 0.0
        asset = self.assets[dst_ip]
        if write_ratio > 0.0 and src_ip not in asset.allowed_write_clients:
            hits.append(_make_eve_alert(
                sid=9800093,
                msg=f"OT Allowlist Violation: UNAUTHORIZED_WRITE (flow write_ratio={write_ratio:.2f}, {src_ip} -> {dst_ip}:{dp})",
                severity="critical",
                mitre_technique_id="T0855",
                mitre_tactic_id="TA0106",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sp,
                dst_port=dp,
                proto=proto,
                app_proto="ot_allowlist",
                category="OT Allowlist Violation",
                detail={"violation": "UNAUTHORIZED_WRITE", "write_ratio": write_ratio, "asset": asset.name or asset.ip},
            ))
        return hits

    @classmethod
    def learn_from_pcap(cls, pcap_path: Path, max_packets: int = 200_000) -> "OTAllowlistPolicy":
        """Auto-build a zero-attack deterministic allowlist baseline from benign PCAP traffic."""
        import scapy.all as scapy

        assets: Dict[str, OTAssetPolicy] = {}
        with scapy.PcapReader(str(pcap_path)) as reader:
            for idx, pkt in enumerate(reader):
                if idx >= max_packets:
                    break
                if not pkt.haslayer(scapy.IP):
                    continue
                ip = pkt[scapy.IP]
                if pkt.haslayer(scapy.TCP):
                    l4 = pkt[scapy.TCP]
                elif pkt.haslayer(scapy.UDP):
                    l4 = pkt[scapy.UDP]
                else:
                    continue
                dp = int(l4.dport)
                sp = int(l4.sport)
                if dp not in ICS_OT_PORTS:
                    continue
                payload = bytes(l4.payload) if l4.payload else b""
                asset = assets.get(ip.dst)
                if asset is None:
                    asset = OTAssetPolicy(ip=ip.dst, name=f"OT-{ip.dst}", role="plc")
                    assets[ip.dst] = asset
                asset.allowed_ports.add(dp)
                asset.allowed_clients.add(ip.src)
                fc, _, is_write = parse_ot_payload(sp, dp, payload)
                if is_write:
                    asset.allowed_write_clients.add(ip.src)
                if _is_control_command(sp, dp, fc, payload):
                    asset.allowed_control_clients.add(ip.src)
                if fc is not None:
                    asset.allowed_fcs_by_client.setdefault(ip.src, set()).add(int(fc))
        return cls(enabled=bool(assets), default_deny_unknown_clients=True, assets=list(assets.values()))


def scan_pcap_with_ot_policy(
    pcap_path: Path,
    *,
    allowlist: Optional[OTAllowlistPolicy] = None,
    matcher: Optional[OTSignatureMatcher] = None,
    max_packets: int = 200_000,
    max_alerts: int = 500,
) -> Dict[str, Any]:
    """Scan a PCAP/PCAPNG with zero-data Suricata OT signatures + optional OT allowlist."""
    import scapy.all as scapy

    sig_matcher = matcher or OTSignatureMatcher()
    if hasattr(sig_matcher, "reset_state"):
        sig_matcher.reset_state()
    packets_scanned = 0
    signature_alerts: List[Dict[str, Any]] = []
    allowlist_alerts: List[Dict[str, Any]] = []
    dedup_sig: Dict[Tuple[int, str, str, int], float] = {}
    dedup_pol: Dict[Tuple[int, str, str, int], float] = {}
    counts_by_sid: Dict[int, int] = {}
    counts_by_severity: Dict[str, int] = {}
    actionable_matches = 0
    audit_write_events = 0

    with scapy.PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            if packets_scanned >= max_packets:
                break
            packets_scanned += 1
            if not pkt.haslayer(scapy.IP):
                continue
            ip = pkt[scapy.IP]
            if pkt.haslayer(scapy.TCP):
                l4 = pkt[scapy.TCP]
                proto = "TCP"
                tcp_flags = int(l4.flags)
            elif pkt.haslayer(scapy.UDP):
                l4 = pkt[scapy.UDP]
                proto = "UDP"
                tcp_flags = 0
            else:
                continue
            payload = bytes(l4.payload) if l4.payload else b""
            ts = float(pkt.time)
            sp, dp = int(l4.sport), int(l4.dport)

            for ev in sig_matcher.match_packet(
                src_ip=ip.src,
                dst_ip=ip.dst,
                src_port=sp,
                dst_port=dp,
                proto=proto,
                payload=payload,
                ts_epoch=ts,
                tcp_flags=tcp_flags,
            ):
                sid = int(ev["alert"]["signature_id"])
                ot_meta = ev.get("cyberguard_ot", {})
                sev = str(ot_meta.get("severity", "medium")).lower()
                is_audit = bool(ot_meta.get("audit_only", False)) or sev == "info"
                counts_by_sid[sid] = counts_by_sid.get(sid, 0) + 1
                counts_by_severity[sev] = counts_by_severity.get(sev, 0) + 1
                if is_audit:
                    audit_write_events += 1
                else:
                    actionable_matches += 1
                key = (sid, ip.src, ip.dst, dp)
                if (ts - dedup_sig.get(key, -1e9)) >= 1.0 and len(signature_alerts) < max_alerts:
                    dedup_sig[key] = ts
                    signature_alerts.append(ev)

            if allowlist is not None and allowlist.enabled:
                for ev in allowlist.evaluate_packet(
                    src_ip=ip.src, dst_ip=ip.dst, src_port=sp, dst_port=dp, proto=proto, payload=payload, ts_epoch=ts
                ):
                    sid = int(ev["alert"]["signature_id"])
                    sev = str(ev.get("cyberguard_ot", {}).get("severity", "critical")).lower()
                    counts_by_sid[sid] = counts_by_sid.get(sid, 0) + 1
                    counts_by_severity[sev] = counts_by_severity.get(sev, 0) + 1
                    key = (sid, ip.src, ip.dst, dp)
                    if (ts - dedup_pol.get(key, -1e9)) >= 1.0 and len(allowlist_alerts) < max_alerts:
                        dedup_pol[key] = ts
                        allowlist_alerts.append(ev)

    return {
        "pcap": str(pcap_path),
        "packets_scanned": packets_scanned,
        "rules_loaded": len(sig_matcher.rules),
        "allowlist_enabled": bool(allowlist and allowlist.enabled),
        "actionable_signature_matches": actionable_matches,
        "audit_write_events": audit_write_events,
        "total_signature_matches": actionable_matches + audit_write_events,
        "total_allowlist_violations": sum(v for k, v in counts_by_sid.items() if k >= 9800090),
        "counts_by_severity": dict(sorted(counts_by_severity.items())),
        "counts_by_sid": {str(k): v for k, v in sorted(counts_by_sid.items())},
        "signature_alerts": signature_alerts,
        "allowlist_alerts": allowlist_alerts,
    }
