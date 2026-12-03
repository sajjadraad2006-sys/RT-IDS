"""Streaming PCAP / PCAPNG to 32 canonical flow feature extractor.

Produces the exact 32-feature schema (``FEATURE_NAMES`` in microseconds)
using the same packet parser (``LiveFlowSniffer.parse_ipv4_packet``) and
bidirectional ``FlowRecord`` state machine as live traffic ingestion, ensuring
zero train/serve/PCAP feature skew without external ``scapy``/``dpkt`` deps.
"""
from __future__ import annotations

import collections
from dataclasses import dataclass
import gzip
import hashlib
import itertools
import json
import logging
from pathlib import Path
import struct
from typing import BinaryIO, Iterator

import numpy as np

from .deduplication import canonical_feature_hashes
from .features import FEATURE_NAMES, FEATURE_NAMES_V4, extract_features_matrix
from .live_sniffer import FlowContextTracker, FlowRecord, LiveFlowSniffer

log = logging.getLogger("cyberguard.detection.pcap_extractor")

_PCAP_MAGICS: dict[bytes, tuple[str, float]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),  # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),  # big-endian, nanoseconds
}
_PCAPNG_SHB_TYPE = 0x0A0D0D0A
_PCAPNG_IDB_TYPE = 0x00000001
_PCAPNG_SPB_TYPE = 0x00000003
_PCAPNG_EPB_TYPE = 0x00000006

_LAN_NOISE_PORTS = frozenset({5353, 1900, 5355, 3702, 137, 138})
_MULTICAST_PREFIXES = tuple(f"{octet}." for octet in range(224, 240))


@dataclass(frozen=True)
class PcapExtractionStats:
    """Summary counters for a streamed PCAP extraction run."""

    packets_total: int
    packets_ipv4_parsed: int
    packets_skipped: int
    flows_extracted: int
    teardown_acks_absorbed: int


def _open_capture_stream(path: Path) -> BinaryIO:
    if path.suffix.lower() == ".gz":
        return gzip.open(path, "rb")
    return path.open("rb")


def _parse_link_layer(
    frame: bytes, link_type: int, endian: str = "<"
) -> tuple[int, bytes | None, bytes] | None:
    """Parse link-layer framing into ``(ethertype, src_mac, l3_payload)``."""
    if link_type == 1:  # Ethernet II (+ optional 802.1Q / QinQ VLAN tags)
        if len(frame) < 14:
            return None
        src_mac = frame[6:12]
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8, 0x9100):
            if len(frame) < offset + 4:
                return None
            ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
            offset += 4
        if ethertype not in (0x0800, 0x0806):
            return None
        return ethertype, src_mac, frame[offset:]
    if link_type in (12, 101):  # Raw IPv4
        if not frame or (frame[0] >> 4) != 4:
            return None
        return 0x0800, None, frame
    if link_type == 0:  # BSD Null / Loopback
        if len(frame) < 4:
            return None
        family = struct.unpack(endian + "I", frame[:4])[0]
        if family not in (2, 24, 28, 30) and socket_endian_af_inet(frame[:4]):
            return 0x0800, None, frame[4:]
        return (0x0800, None, frame[4:]) if family == 2 else None
    if link_type == 113:  # Linux cooked SLL v1
        if len(frame) < 16:
            return None
        proto = struct.unpack("!H", frame[14:16])[0]
        src_mac = frame[6:12] if len(frame) >= 12 else None
        return (proto, src_mac, frame[16:]) if proto in (0x0800, 0x0806) else None
    if link_type == 276:  # Linux cooked SLL v2
        if len(frame) < 20:
            return None
        proto = struct.unpack("!H", frame[0:2])[0]
        src_mac = frame[12:18] if len(frame) >= 18 else None
        return (proto, src_mac, frame[20:]) if proto in (0x0800, 0x0806) else None
    return None


def _strip_link_layer(frame: bytes, link_type: int, endian: str = "<") -> bytes | None:
    """Strip link-layer framing and return raw IPv4 bytes, or None if non-IPv4."""
    parsed = _parse_link_layer(frame, link_type, endian)
    if parsed is None or parsed[0] != 0x0800:
        return None
    return parsed[2]


def socket_endian_af_inet(prefix: bytes) -> bool:
    return struct.unpack("<I", prefix)[0] == 2 or struct.unpack(">I", prefix)[0] == 2


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    buf = stream.read(n)
    return buf if buf is not None else b""


def _iter_classic_pcap(
    stream: BinaryIO,
    first_four: bytes,
) -> Iterator[tuple[float, bytes, int, str]]:
    if first_four not in _PCAP_MAGICS:
        raise ValueError(f"Unsupported PCAP magic header: {first_four.hex()}")
    endian, subsec_scale = _PCAP_MAGICS[first_four]
    rest_global = _read_exact(stream, 20)
    if len(rest_global) < 20:
        return
    _ver_maj, _ver_min, _tz, _sigfigs, _snaplen, link_type = struct.unpack(
        endian + "HHiiII", rest_global
    )
    rec_struct = struct.Struct(endian + "IIII")
    while True:
        hdr = _read_exact(stream, 16)
        if not hdr:
            break
        if len(hdr) < 16:
            log.warning("Truncated classic PCAP packet header; stopping stream")
            break
        ts_sec, ts_subsec, incl_len, _orig_len = rec_struct.unpack(hdr)
        if incl_len > 64 * 1024 * 1024:
            raise ValueError(f"Suspiciously large PCAP packet length: {incl_len}")
        pkt = _read_exact(stream, incl_len)
        if len(pkt) < incl_len:
            log.warning("Truncated classic PCAP packet payload; stopping stream")
            break
        yield float(ts_sec) + float(ts_subsec) * subsec_scale, pkt, link_type, endian


def _parse_pcapng_ts_resol(options_bytes: bytes, endian: str) -> float:
    offset = 0
    while offset + 4 <= len(options_bytes):
        opt_code, opt_len = struct.unpack(endian + "HH", options_bytes[offset : offset + 4])
        offset += 4
        if opt_code == 0:
            break
        val = options_bytes[offset : offset + opt_len]
        padded_len = (opt_len + 3) & ~3
        offset += padded_len
        if opt_code == 9 and len(val) >= 1:
            raw = val[0]
            if raw & 0x80:
                return 2.0 ** (-(raw & 0x7F))
            return 10.0 ** (-raw)
    return 1e-6


def _iter_pcapng(
    stream: BinaryIO,
    first_four: bytes,
) -> Iterator[tuple[float, bytes, int, str]]:
    """Stream Enhanced/Simple Packet Blocks from a PCAPNG capture."""
    shb_len_bytes = _read_exact(stream, 4)
    shb_magic = _read_exact(stream, 4)
    if len(shb_len_bytes) < 4 or len(shb_magic) < 4:
        return
    if shb_magic == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif shb_magic == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        raise ValueError(f"Invalid PCAPNG byte-order magic: {shb_magic.hex()}")

    shb_total_len = struct.unpack(endian + "I", shb_len_bytes)[0]
    remaining = max(0, shb_total_len - 12)
    if remaining:
        _read_exact(stream, remaining)

    interfaces: list[tuple[int, float]] = []
    while True:
        hdr = _read_exact(stream, 8)
        if not hdr:
            break
        if len(hdr) < 8:
            break
        block_type, total_len = struct.unpack(endian + "II", hdr)
        if total_len < 12 or total_len > 64 * 1024 * 1024:
            raise ValueError(f"Invalid PCAPNG block length: {total_len}")
        body = _read_exact(stream, total_len - 8)
        if len(body) < total_len - 8:
            break
        payload = body[:-4]  # strip trailing repeated block_total_length

        if block_type == _PCAPNG_SHB_TYPE:
            if len(payload) >= 4:
                if payload[:4] == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif payload[:4] == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
            interfaces = []
        elif block_type == _PCAPNG_IDB_TYPE and len(payload) >= 8:
            link_type, _reserved, _snaplen = struct.unpack(endian + "HHI", payload[:8])
            ts_resol = _parse_pcapng_ts_resol(payload[8:], endian)
            interfaces.append((link_type, ts_resol))
        elif block_type == _PCAPNG_EPB_TYPE and len(payload) >= 20:
            iface_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack(
                endian + "IIIII", payload[:20]
            )
            pkt = payload[20 : 20 + cap_len]
            if len(pkt) == cap_len and iface_id < len(interfaces):
                link_type, ts_resol = interfaces[iface_id]
                ts = float((ts_hi << 32) | ts_lo) * ts_resol
                yield ts, pkt, link_type, endian
        elif block_type == _PCAPNG_SPB_TYPE and len(payload) >= 4 and interfaces:
            pkt = payload[4:]
            link_type, _ts_resol = interfaces[0]
            yield 0.0, pkt, link_type, endian


def iter_pcap_packets(pcap_path: str | Path) -> Iterator[tuple[float, bytes, int, str]]:
    """Yield ``(timestamp_sec, raw_frame_bytes, link_type, endian)`` from PCAP or PCAPNG."""
    path = Path(pcap_path)
    with _open_capture_stream(path) as stream:
        first_four = _read_exact(stream, 4)
        if not first_four:
            return
        if len(first_four) < 4:
            raise ValueError(f"Truncated capture file header: {path}")
        magic_le = struct.unpack("<I", first_four)[0]
        if magic_le == _PCAPNG_SHB_TYPE:
            yield from _iter_pcapng(stream, first_four)
        else:
            yield from _iter_classic_pcap(stream, first_four)


def _is_lan_discovery_noise(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bool:
    return (
        dst_ip.startswith(_MULTICAST_PREFIXES)
        or dst_ip == "255.255.255.255"
        or dst_ip.endswith(".255")
        or dst_port in _LAN_NOISE_PORTS
        or src_port in _LAN_NOISE_PORTS
    )


def extract_pcap_flows(
    pcap_path: str | Path,
    *,
    idle_timeout_sec: float = 15.0,
    active_timeout_sec: float = 120.0,
    time_wait_sec: float = 2.0,
    max_active_flows: int = 100_000,
    max_flows: int | None = None,
    filter_lan_noise: bool = False,
    schema_version: str = "v1",
) -> tuple[np.ndarray, np.ndarray, list[dict], PcapExtractionStats]:
    """Stream a PCAP/PCAPNG file into canonical float32 flow features (N x 32 for v1, N x 46 for v4).

    Args:
        pcap_path: Path to ``.pcap``, ``.pcapng``, or ``.pcap.gz`` file.
        idle_timeout_sec: Idle timeout matching ``LiveFlowSniffer`` (default 15s).
        active_timeout_sec: Active flow duration cap matching ``LiveFlowSniffer`` (default 120s).
        time_wait_sec: Teardown ACK absorption window (default 2s).
        max_active_flows: Bounded flow-table limit for multi-GB captures.
        max_flows: Optional cap on total flushed flows returned.
        filter_lan_noise: Whether to skip mDNS/SSDP/LLMNR/NetBIOS multicast/broadcast noise.
        schema_version: ``"v1"`` (32 features) or ``"v4"`` (46 CPS/OT/L2/temporal features).

    Returns:
        ``(X_matrix, timestamps_ns, flow_dicts, stats)``
    """
    is_v4 = schema_version == "v4"
    target_features = FEATURE_NAMES_V4 if is_v4 else FEATURE_NAMES
    parser = LiveFlowSniffer(idle_timeout_sec=idle_timeout_sec, active_timeout_sec=active_timeout_sec)
    context_tracker = FlowContextTracker()
    active_flows: dict[tuple[str, str, int, int, int], FlowRecord] = {}
    closed_flows: collections.OrderedDict[tuple[str, str, int, int, int], float] = collections.OrderedDict()
    flushed_dicts: list[dict] = []
    flushed_ts_ns: list[int] = []

    packets_total = 0
    packets_ipv4_parsed = 0
    packets_skipped = 0
    teardown_absorbed = 0
    last_sweep_ts: float | None = None

    def _record_closed(fwd_key: tuple, rev_key: tuple, ts: float) -> None:
        closed_flows[fwd_key] = ts
        closed_flows[rev_key] = ts
        while len(closed_flows) > 20_000:
            closed_flows.popitem(last=False)

    def _flush_record(flow: FlowRecord) -> None:
        feat = flow.to_feature_dict(context_tracker=context_tracker)
        flushed_dicts.append(feat)
        flushed_ts_ns.append(int(flow.start_time * 1e9))

    def _sweep_expired(now: float) -> None:
        expired = [
            key
            for key, rec in active_flows.items()
            if (now - rec.last_time >= idle_timeout_sec) or (now - rec.start_time >= active_timeout_sec)
        ]
        for key in expired:
            rec = active_flows.pop(key, None)
            if rec is not None:
                _flush_record(rec)
                rev = (key[1], key[0], key[3], key[2], key[4])
                _record_closed(key, rev, now)
                if max_flows is not None and len(flushed_dicts) >= max_flows:
                    return

    def _ingest_packet(
        *,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: int,
        length: int,
        tcp_flags: int,
        win_size: int,
        ts: float,
        header_len: int,
        l4_payload_len: int | None,
        ot_func_code: int | None,
        ot_is_read: bool,
        ot_is_write: bool,
    ) -> bool:
        nonlocal teardown_absorbed
        fwd_key = (src_ip, dst_ip, src_port, dst_port, proto)
        rev_key = (dst_ip, src_ip, dst_port, src_port, proto)

        if fwd_key not in active_flows and rev_key not in active_flows:
            closed_at = closed_flows.get(fwd_key) or closed_flows.get(rev_key)
            if closed_at is not None and (ts - closed_at) <= time_wait_sec:
                if (tcp_flags & 0x10) and not (tcp_flags & 0x02):
                    teardown_absorbed += 1
                    return False

        if fwd_key in active_flows:
            flow = active_flows[fwd_key]
            flow.update(
                length, is_fwd=True, tcp_flags=tcp_flags, win_size=win_size, timestamp=ts,
                header_len=header_len, l4_payload_len=l4_payload_len,
                ot_func_code=ot_func_code, ot_is_read=ot_is_read, ot_is_write=ot_is_write,
            )
            flow_key = fwd_key
        elif rev_key in active_flows:
            flow = active_flows[rev_key]
            flow.update(
                length, is_fwd=False, tcp_flags=tcp_flags, win_size=win_size, timestamp=ts,
                header_len=header_len, l4_payload_len=l4_payload_len,
                ot_func_code=ot_func_code, ot_is_read=ot_is_read, ot_is_write=ot_is_write,
            )
            flow_key = rev_key
        else:
            if len(active_flows) >= max_active_flows:
                evict_n = max(1, max_active_flows // 20)
                for old_key in list(itertools.islice(active_flows.keys(), evict_n)):
                    old_rec = active_flows.pop(old_key, None)
                    if old_rec is not None:
                        _flush_record(old_rec)
                        if max_flows is not None and len(flushed_dicts) >= max_flows:
                            return True
                if max_flows is not None and len(flushed_dicts) >= max_flows:
                    return True
            context_tracker.record_flow_start(src_ip, dst_ip, dst_port, ts)
            flow = FlowRecord(fwd_key, is_forward=True, timestamp=ts)
            flow.update(
                length, is_fwd=True, tcp_flags=tcp_flags, win_size=win_size, timestamp=ts,
                header_len=header_len, l4_payload_len=l4_payload_len,
                ot_func_code=ot_func_code, ot_is_read=ot_is_read, ot_is_write=ot_is_write,
            )
            active_flows[fwd_key] = flow
            flow_key = fwd_key

        if flow.rst_seen or (flow.fin_fwd and flow.fin_bwd) or (flow.bwd_packets == 0 and flow.fin_fwd):
            popped = active_flows.pop(flow_key, None)
            if popped is not None:
                _flush_record(popped)
                _record_closed(fwd_key, rev_key, ts)
                if max_flows is not None and len(flushed_dicts) >= max_flows:
                    return True
        return False

    for ts, frame, link_type, endian in iter_pcap_packets(pcap_path):
        packets_total += 1
        link_parsed = _parse_link_layer(frame, link_type, endian)
        if link_parsed is None:
            packets_skipped += 1
            continue
        ethertype, src_mac, l3_bytes = link_parsed

        if ethertype == 0x0806:
            arp_parsed = parser.parse_arp_packet(l3_bytes, src_mac=src_mac)
            if arp_parsed is None:
                packets_skipped += 1
                continue
            sender_ip, target_ip, sender_mac = arp_parsed
            context_tracker.record_packet_l2(sender_ip, sender_mac, ts)
            if not is_v4:
                packets_skipped += 1
                continue
            stop = _ingest_packet(
                src_ip=sender_ip,
                dst_ip=target_ip,
                src_port=0,
                dst_port=0,
                proto=0,
                length=len(l3_bytes),
                tcp_flags=0,
                win_size=0,
                ts=ts,
                header_len=len(l3_bytes),
                l4_payload_len=0,
                ot_func_code=None,
                ot_is_read=False,
                ot_is_write=False,
            )
            if stop:
                break
            continue

        parsed = parser.parse_ipv4_packet(l3_bytes, has_ethernet=False)
        if parsed is None:
            packets_skipped += 1
            continue

        src_ip, dst_ip, src_port, dst_port, proto, length, tcp_flags, win_size = parsed
        header_len = getattr(parsed, "header_len", 20)
        if filter_lan_noise and _is_lan_discovery_noise(src_ip, dst_ip, src_port, dst_port):
            packets_skipped += 1
            continue

        packets_ipv4_parsed += 1
        if src_mac is not None:
            context_tracker.record_packet_l2(src_ip, src_mac, ts)

        stop = _ingest_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            length=length,
            tcp_flags=tcp_flags,
            win_size=win_size,
            ts=ts,
            header_len=header_len,
            l4_payload_len=getattr(parsed, "l4_payload_len", None),
            ot_func_code=getattr(parsed, "ot_func_code", None),
            ot_is_read=getattr(parsed, "ot_is_read", False),
            ot_is_write=getattr(parsed, "ot_is_write", False),
        )
        if stop:
            break

        if last_sweep_ts is None:
            last_sweep_ts = ts
        elif ts - last_sweep_ts >= 1.0:
            _sweep_expired(ts)
            last_sweep_ts = ts
            if max_flows is not None and len(flushed_dicts) >= max_flows:
                break

    if max_flows is None or len(flushed_dicts) < max_flows:
        for key in list(active_flows.keys()):
            rec = active_flows.pop(key, None)
            if rec is not None:
                _flush_record(rec)
                if max_flows is not None and len(flushed_dicts) >= max_flows:
                    break

    X = (
        extract_features_matrix(flushed_dicts, feature_names=target_features)
        if flushed_dicts
        else np.zeros((0, len(target_features)), dtype=np.float32)
    )
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    ts_arr = np.asarray(flushed_ts_ns, dtype=np.int64)
    stats = PcapExtractionStats(
        packets_total=packets_total,
        packets_ipv4_parsed=packets_ipv4_parsed,
        packets_skipped=packets_skipped,
        flows_extracted=len(flushed_dicts),
        teardown_acks_absorbed=teardown_absorbed,
    )
    return X, ts_arr, flushed_dicts, stats


def write_fingerprint_sidecar(
    X: np.ndarray,
    labels: np.ndarray | list[str],
    output_path: str | Path,
) -> Path:
    """Write a ``cyberguard-feature-fingerprints-jsonl-v1`` sidecar excluding labels from hashes."""
    if len(X) != len(labels):
        raise ValueError("X and labels must have identical lengths")
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    matrix = np.asarray(X, dtype=np.float32)
    with out.open("w", encoding="utf-8") as handle:
        for idx in range(len(matrix)):
            digest = hashlib.sha256(b"cyberguard-canonical-flow-v1:" + matrix[idx].tobytes()).hexdigest()
            record = {"feature_sha256": digest, "label": str(labels[idx])}
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    return out


def export_pcap_to_npz(
    pcap_path: str | Path,
    output_npz: str | Path,
    *,
    label: str,
    sidecar_jsonl: str | Path | None = None,
    idle_timeout_sec: float = 15.0,
    active_timeout_sec: float = 120.0,
    max_flows: int | None = None,
    filter_lan_noise: bool = False,
    schema_version: str = "v1",
) -> PcapExtractionStats:
    """Extract a PCAP into canonical `.npz` arrays (and optional fingerprint JSONL sidecar)."""
    target_features = FEATURE_NAMES_V4 if schema_version == "v4" else FEATURE_NAMES
    X, ts_ns, _dicts, stats = extract_pcap_flows(
        pcap_path,
        idle_timeout_sec=idle_timeout_sec,
        active_timeout_sec=active_timeout_sec,
        max_flows=max_flows,
        filter_lan_noise=filter_lan_noise,
        schema_version=schema_version,
    )
    y = np.full(len(X), str(label), dtype="U32")
    exact_h, near_h = canonical_feature_hashes(X, feature_names=target_features) if len(X) else (
        np.empty(0, dtype=np.uint64),
        np.empty(0, dtype=np.uint64),
    )

    out_path = Path(output_npz)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".npz.tmp")
    with tmp_path.open("wb") as handle:
        np.savez_compressed(
            handle,
            X=X,
            y=y,
            timestamps=ts_ns,
            row_hashes=np.asarray(exact_h, dtype=np.uint64),
            near_hashes=np.asarray(near_h, dtype=np.uint64),
        )
    tmp_path.replace(out_path)

    if sidecar_jsonl is not None:
        write_fingerprint_sidecar(X, y, sidecar_jsonl)
    return stats


def align_flows_with_telemetry(
    X: np.ndarray,
    flow_dicts: list[dict],
    telemetry_timestamps: np.ndarray,
    telemetry_values: np.ndarray,
    physical_twin,
    *,
    telemetry_labels: list[str] | np.ndarray | None = None,
    pad_sec: float = 0.15,
) -> tuple[np.ndarray, list[str]]:
    """Fuse synchronized physical-twin residual/conflict features into v4 PCAP flow rows."""
    if len(X) != len(flow_dicts):
        raise ValueError("X and flow_dicts must have identical lengths")
    if X.ndim != 2 or X.shape[1] != len(FEATURE_NAMES_V4):
        raise ValueError(f"Expected 46-feature v4 matrix, got shape {X.shape}")

    ts_tel = np.asarray(telemetry_timestamps, dtype=np.float64)
    if len(ts_tel) == 0:
        raise ValueError("telemetry_timestamps must not be empty")
    order = np.argsort(ts_tel, kind="mergesort")
    ts_sorted = ts_tel[order]
    vals_sorted = np.asarray(telemetry_values, dtype=np.float64)[order]
    labels_sorted = (
        [str(telemetry_labels[i]) for i in order]
        if telemetry_labels is not None
        else ["Benign"] * len(ts_sorted)
    )

    res_seq, conf_seq = physical_twin.score_sequence(vals_sorted)
    idx_res = FEATURE_NAMES_V4.index("physical_residual_score")
    idx_conf = FEATURE_NAMES_V4.index("actuation_safety_conflict")

    X_fused = np.array(X, dtype=np.float32, copy=True)
    flow_labels: list[str] = []

    for row_i, fd in enumerate(flow_dicts):
        t0 = float(fd.get("start_time", 0.0)) - pad_sec
        t1 = float(fd.get("last_time", t0)) + pad_sec
        lo = int(np.searchsorted(ts_sorted, t0, side="left"))
        hi = int(np.searchsorted(ts_sorted, t1, side="right"))
        if hi <= lo:
            nearest = int(np.clip(lo, 0, len(ts_sorted) - 1))
            if nearest > 0 and abs(ts_sorted[nearest - 1] - (t0 + pad_sec)) < abs(ts_sorted[nearest] - (t0 + pad_sec)):
                nearest -= 1
            lo, hi = nearest, nearest + 1

        res_win = res_seq[lo:hi]
        conf_win = conf_seq[lo:hi]
        X_fused[row_i, idx_res] = float(np.percentile(res_win, 90))
        X_fused[row_i, idx_conf] = float(np.percentile(conf_win, 90))
        fd["physical_residual_score"] = float(X_fused[row_i, idx_res])
        fd["actuation_safety_conflict"] = float(X_fused[row_i, idx_conf])

        win_labels = labels_sorted[lo:hi]
        anom_labels = [lbl for lbl in win_labels if lbl not in ("Benign", "Recovery")]
        if anom_labels:
            chosen = collections.Counter(anom_labels).most_common(1)[0][0]
        elif "Recovery" in win_labels:
            chosen = "Recovery"
        else:
            chosen = "Benign"
        flow_labels.append(chosen)

    return X_fused, flow_labels
