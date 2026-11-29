"""Ground-truth per-flow label adapters for untouched independent PCAP benchmarks.

Currently supports:
- ``ait_russellmitchell``: AIT-LDSv2 ``russellmitchell`` scenario using the
  verified attacker IPs (``192.168.230.122``, OpenVPN tunnel ``10.9.0.10``,
  VPN NAT ``172.19.131.174`` during foothold/escalate) and exact timestamps
  from ``processing/config/attacker*.yaml`` & ``gather/attacker_0/logs/attacks.log``.
- ``ctu13_binetflow``: CTU-13 Botnet captures paired with their ground-truth
  ``.binetflow`` NetFlow label files.
"""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable

# Verified timestamps (UTC epoch seconds) from russellmitchell.zip:
# - dnsteal: 2022-01-20T12:48:24Z .. 2022-01-24T13:50:04Z
_AIT_DNSTEAL_START = 1642682904.0
_AIT_DNSTEAL_END = 1643032204.0
# - foothold recon (traceroute, dns_brute_force, host_discover_dmz/local, service_scan):
#   2022-01-24T03:01:00Z .. 2022-01-24T03:57:26Z
_AIT_FOOTHOLD_START = 1642993260.0
_AIT_RECON_END = 1642996646.0
# - foothold web attacks (dirb_scan, wpscan, upload_rce_shell, host_recon_commands):
#   2022-01-24T03:57:26Z .. 2022-01-24T03:59:25Z
_AIT_WEB_END = 1642996765.0
# - escalate (reverse shell on port 47124 + post-exploitation):
#   2022-01-24T04:36:57Z .. 2022-01-24T04:38:15Z
_AIT_ESCALATE_START = 1642999017.0
_AIT_ESCALATE_END = 1642999095.0

_AIT_DIRECT_ATTACKER_IPS = frozenset({"192.168.230.122", "10.9.0.10"})
_AIT_VPN_NAT_IP = "172.19.131.174"
_AIT_INTERNAL_NON_EXFIL_DNS_IPS = frozenset({"127.0.0.1", "127.0.0.53"})


def label_ait_russellmitchell_flow(flow: dict, timestamp_sec: float) -> str:
    """Return canonical CyberGuard label for one flow in AIT-LDSv2 russellmitchell."""
    src_ip = str(flow.get("src_ip", ""))
    dst_ip = str(flow.get("dst_ip", ""))
    src_port = int(flow.get("src_port", 0) or 0)
    dst_port = int(flow.get("dst_port", 0) or 0)
    ts = float(timestamp_sec)

    involves_direct = (src_ip in _AIT_DIRECT_ATTACKER_IPS) or (dst_ip in _AIT_DIRECT_ATTACKER_IPS)
    involves_vpn_nat = (src_ip == _AIT_VPN_NAT_IP) or (dst_ip == _AIT_VPN_NAT_IP)

    # 1. DNSteal exfiltration on port 53 involving attacker_0 (192.168.230.122)
    if (
        _AIT_DNSTEAL_START <= ts <= _AIT_DNSTEAL_END
        and (src_port == 53 or dst_port == 53)
        and ("192.168.230.122" in (src_ip, dst_ip))
        and src_ip not in _AIT_INTERNAL_NON_EXFIL_DNS_IPS
        and dst_ip not in _AIT_INTERNAL_NON_EXFIL_DNS_IPS
    ):
        return "Infiltration"

    # 2. Foothold & Escalate windows (2022-01-24 03:01..04:38 UTC)
    if _AIT_FOOTHOLD_START <= ts <= _AIT_ESCALATE_END and (involves_direct or involves_vpn_nat):
        # Exclude NTP background sync from attacker_0
        if src_port == 123 or dst_port == 123:
            return "Benign"
        if ts <= _AIT_RECON_END:
            return "PortScan"
        if ts <= _AIT_WEB_END:
            return "WebAttack"
        if _AIT_ESCALATE_START <= ts <= _AIT_ESCALATE_END:
            return "Infiltration"
        return "WebAttack"

    return "Benign"


def label_ait_russellmitchell_batch(
    flow_dicts: Iterable[dict],
    timestamps_ns,
) -> list[str]:
    """Label a batch of extracted AIT-LDSv2 flows."""
    return [
        label_ait_russellmitchell_flow(flow, float(ts_ns) / 1e9)
        for flow, ts_ns in zip(flow_dicts, timestamps_ns)
    ]


_PROTO_NAME_TO_NUM = {
    "tcp": 6,
    "udp": 17,
    "icmp": 1,
}


def _canonical_ctu13_label(raw_label: str) -> str:
    lower = raw_label.strip().lower()
    if "botnet" in lower:
        if "ddos" in lower or "dos" in lower:
            return "DDoS"
        if "scan" in lower:
            return "PortScan"
        return "Bot"
    return "Benign"


class Ctu13BinetflowIndex:
    """Fast 5-tuple + fallback botnet-IP label lookup built from a CTU-13 ``.binetflow`` file."""

    def __init__(self, binetflow_path: str | Path) -> None:
        self.path = Path(binetflow_path)
        self._tuple_labels: dict[tuple[str, str, int, int, int], str] = {}
        self._botnet_ips: set[str] = set()
        self._load()

    @staticmethod
    def _parse_port(raw: str) -> int:
        val = (raw or "").strip()
        if not val:
            return 0
        try:
            return int(val, 0)
        except ValueError:
            return 0

    def _load(self) -> None:
        with self.path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                src_ip = (row.get("SrcAddr") or "").strip()
                dst_ip = (row.get("DstAddr") or "").strip()
                proto_raw = (row.get("Proto") or "").strip().lower()
                proto = _PROTO_NAME_TO_NUM.get(proto_raw, 0)
                sport = self._parse_port(row.get("Sport") or "")
                dport = self._parse_port(row.get("Dport") or "")
                label = _canonical_ctu13_label(row.get("Label") or "")
                if not src_ip or not dst_ip:
                    continue
                fwd = (src_ip, dst_ip, sport, dport, proto)
                rev = (dst_ip, src_ip, dport, sport, proto)
                # Attack label wins if multiple flows share a 5-tuple
                if label != "Benign" or fwd not in self._tuple_labels:
                    self._tuple_labels[fwd] = label
                    self._tuple_labels[rev] = label
                if label != "Benign":
                    # In CTU-13, From-Botnet originates from infected internal host SrcAddr
                    if "from-botnet" in (row.get("Label") or "").lower():
                        self._botnet_ips.add(src_ip)

    def label_flow(self, flow: dict) -> str:
        key = (
            str(flow.get("src_ip", "")),
            str(flow.get("dst_ip", "")),
            int(flow.get("src_port", 0) or 0),
            int(flow.get("dst_port", 0) or 0),
            int(flow.get("proto", 0) or 0),
        )
        hit = self._tuple_labels.get(key)
        if hit is not None:
            return hit
        if key[0] in self._botnet_ips or key[1] in self._botnet_ips:
            return "Bot"
        return "Benign"

    def label_batch(self, flow_dicts: Iterable[dict]) -> list[str]:
        return [self.label_flow(flow) for flow in flow_dicts]
