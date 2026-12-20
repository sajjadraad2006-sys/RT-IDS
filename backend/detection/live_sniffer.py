"""Live Network Packet Capture & Flow Aggregation Engine.

Provides real-time line-rate packet sniffing and bidirectional flow assembly:
- Raw socket listener (IPv4 TCP/UDP/ICMP) with promiscuous mode support.
- Bidirectional 5-tuple flow aggregation with active and idle timeout flushing.
- Online feature extraction generating the 32 standard CICFlowMeter features.
- Streaming integration into CyberGuard Pipeline v2.
- Safe non-root simulation / harness mode for testing and development.
"""
from __future__ import annotations

import collections
import logging
import math
import os
import platform
import socket
import struct
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .features import (
    FEATURE_NAMES,
    dst_port_category,
    is_ics_ot_port,
    transport_proto_code,
)

logger = logging.getLogger("cyberguard.detection.live_sniffer")

_MODBUS_READ_FCS = frozenset({0x01, 0x02, 0x03, 0x04, 0x07, 0x0B, 0x0C, 0x11, 0x14, 0x18})
_MODBUS_WRITE_FCS = frozenset({0x05, 0x06, 0x08, 0x0F, 0x10, 0x15, 0x16, 0x17, 0x2B})
_DNP3_READ_FCS = frozenset({0x01, 0x16, 0x17})
_DNP3_WRITE_FCS = frozenset({0x02, 0x03, 0x04, 0x05, 0x06, 0x0D, 0x0E, 0x0F, 0x10, 0x12, 0x13, 0x14, 0x15})
_S7_READ_FCS = frozenset({0x04, 0x1D, 0x1E, 0x1F})
_S7_WRITE_FCS = frozenset({0x05, 0x1A, 0x1B, 0x1C, 0x28, 0x29})  # write var, download block, PI-service, stop
_S7PLUS_READ_FCS = frozenset({0x04BB, 0x0524, 0x054C, 0x0586})
_S7PLUS_WRITE_FCS = frozenset({0x04CA, 0x04D4, 0x04F2, 0x0542, 0x056B})
_ENIP_KNOWN_CMDS = frozenset({0x0001, 0x0004, 0x0063, 0x0064, 0x0065, 0x0066, 0x006F, 0x0070})
_ENIP_DISCOVERY_CMDS = frozenset({0x0004, 0x0063, 0x0064})
_CIP_READ_SVCS = frozenset({0x01, 0x03, 0x0E, 0x4C, 0x52})
_CIP_WRITE_SVCS = frozenset({0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 0x4D, 0x4E, 0x53, 0x5B, 0x5C})
_IEC104_READ_TYPES = frozenset({*range(1, 45), 70, 100, 101, 102})
_IEC104_WRITE_TYPES = frozenset({*range(45, 52), *range(58, 65), 103, 105, 107, 110, 111, 112, 113})
_BACNET_READ_SVCS = frozenset({0x0C, 0x0E})
_BACNET_WRITE_SVCS = frozenset({0x0F, 0x10, 0x11, 0x14})
_FINS_READ_CMDS = frozenset({0x0101, 0x0501, 0x0601})
_FINS_WRITE_CMDS = frozenset({0x0102, 0x0104, 0x0401, 0x0402, 0x2301, 0x2302})
_OPCUA_MSG_TYPES = (b"HEL", b"ACK", b"ERR", b"OPN", b"CLO", b"MSG")


def _parse_enip_cip_service(payload: bytes) -> int | None:
    """Extract CIP service ID from EtherNet/IP SendRRData/SendUnitData CPF items."""
    if len(payload) < 36:
        return None
    item_count = int.from_bytes(payload[30:32], "little")
    if item_count <= 0 or item_count > 16:
        return None
    off = 32
    for _ in range(item_count):
        if off + 4 > len(payload):
            break
        type_id = int.from_bytes(payload[off : off + 2], "little")
        item_len = int.from_bytes(payload[off + 2 : off + 4], "little")
        data_off = off + 4
        if data_off + item_len > len(payload):
            break
        if type_id == 0x00B2 and item_len >= 1:  # Unconnected Data Item
            return payload[data_off] & 0x7F
        if type_id == 0x00B1 and item_len >= 3:  # Connected Data Item (2-byte seq + CIP)
            return payload[data_off + 2] & 0x7F
        off = data_off + item_len
    return None


def parse_ot_payload(src_port: int, dst_port: int, payload: bytes) -> tuple[int | None, bool, bool]:
    """Extract OT/ICS function code and read/write classification from L4 payload."""
    if not payload:
        return None, False, False
    ports = (int(src_port), int(dst_port))
    # Modbus/TCP (port 502): MBAP 7 bytes (proto_id == 0) + function code
    if 502 in ports and len(payload) >= 8 and payload[2:4] == b"\x00\x00":
        fc = payload[7]
        return fc, (fc in _MODBUS_READ_FCS), (fc in _MODBUS_WRITE_FCS)
    # DNP3 (port 20000): 0x05 0x64 start bytes + application FC at offset 12
    if 20000 in ports and len(payload) >= 13 and payload[0:2] == b"\x05\x64":
        fc = payload[12]
        return fc, (fc in _DNP3_READ_FCS), (fc in _DNP3_WRITE_FCS)
    # S7comm classic (0x32) and S7comm-Plus (0x72) over TPKT/COTP (port 102)
    if 102 in ports and payload[0:2] == b"\x03\x00" and len(payload) >= 16:
        proto_id = payload[7]
        if proto_id == 0x32 and len(payload) >= 18:
            rosctr = payload[8]
            if rosctr in (0x02, 0x03):
                if len(payload) < 20:
                    return None, False, False
                fc = payload[19]
            elif rosctr == 0x07 and len(payload) >= 22:
                fc = payload[21]
            else:
                fc = payload[17]
            return fc, (fc in _S7_READ_FCS), (fc in _S7_WRITE_FCS)
        if proto_id == 0x72:
            fc = int.from_bytes(payload[14:16], "big")
            return fc, (fc in _S7PLUS_READ_FCS), (fc in _S7PLUS_WRITE_FCS)
    # IEC 60870-5-104 (port 2404): APCI start byte 0x68 + APDU length + control fields
    if 2404 in ports and len(payload) >= 6 and payload[0] == 0x68 and payload[1] >= 4:
        ctrl0 = payload[2]
        if (ctrl0 & 0x01) == 0 and len(payload) >= 7:  # I-frame with ASDU Type ID
            type_id = payload[6]
            return type_id, (type_id in _IEC104_READ_TYPES), (type_id in _IEC104_WRITE_TYPES)
        if (ctrl0 & 0x03) == 0x03:  # U-frame (STARTDT/STOPDT/TESTFR)
            return (0x100 | ctrl0), False, False
        return (0x200 | (ctrl0 & 0x03)), False, False
    # OPC UA TCP binary transport (port 4840): 3-byte chunk header (HEL/ACK/ERR/OPN/CLO/MSG)
    if 4840 in ports and len(payload) >= 8 and payload[0:3] in _OPCUA_MSG_TYPES:
        fc = int.from_bytes(payload[0:3], "big")
        return fc, False, False
    # EtherNet/IP (port 44818): 24-byte encapsulation header + optional CIP service parse
    if 44818 in ports and len(payload) >= 24:
        cmd = int.from_bytes(payload[0:2], "little")
        if cmd in _ENIP_KNOWN_CMDS:
            if cmd in (0x006F, 0x0070):
                cip_svc = _parse_enip_cip_service(payload)
                if cip_svc is not None:
                    return (0x1000 | cip_svc), (cip_svc in _CIP_READ_SVCS), (cip_svc in _CIP_WRITE_SVCS)
            return cmd, (cmd in _ENIP_DISCOVERY_CMDS), False
    # BACnet/IP (port 47808): BVLC 0x81 header -> NPDU -> APDU Confirmed Request
    if 47808 in ports and len(payload) >= 10 and payload[0] == 0x81:
        bvlc_func = payload[1]
        if bvlc_func in (0x0A, 0x0B):  # Original-Unicast / Original-Broadcast-NPDU
            npdu_ctrl = payload[5]
            apdu_off = 6
            if npdu_ctrl & 0x20:  # DNET present
                if apdu_off + 3 > len(payload):
                    return None, False, False
                dlen = payload[apdu_off + 2]
                apdu_off += 3 + dlen
            if npdu_ctrl & 0x08:  # SNET present
                if apdu_off + 3 > len(payload):
                    return None, False, False
                slen = payload[apdu_off + 2]
                apdu_off += 3 + slen
            if npdu_ctrl & 0x20:  # Hop count
                apdu_off += 1
            if apdu_off + 4 <= len(payload) and (payload[apdu_off] & 0xF0) == 0x00:
                svc = payload[apdu_off + 3]
                return svc, (svc in _BACNET_READ_SVCS), (svc in _BACNET_WRITE_SVCS)
    # Omron FINS/TCP (port 9600): "FINS" magic + 16-byte TCP header + 10-byte FINS header + MRC/SRC
    if 9600 in ports and len(payload) >= 28 and payload[0:4] == b"FINS":
        cmd = int.from_bytes(payload[26:28], "big")
        return cmd, (cmd in _FINS_READ_CMDS), (cmd in _FINS_WRITE_CMDS)
    # MQTT (port 1883 / 8883)
    if (1883 in ports or 8883 in ports) and len(payload) >= 2:
        pkt_type = (payload[0] >> 4) & 0x0F
        if 1 <= pkt_type <= 14:
            return pkt_type, (pkt_type == 8), (pkt_type == 3)
    return None, False, False


class FlowContextTracker:
    """Bounded sliding-window cross-flow, L2 MAC-IP churn, and OT baseline tracker.

    Shared identically by ``LiveFlowSniffer`` and ``pcap_extractor.py`` for zero
    train/serve/PCAP feature skew on Track 3 (v4) contextual features.
    """

    def __init__(
        self,
        window_sec: float = 10.0,
        l2_window_sec: float = 60.0,
        max_hosts: int = 20_000,
    ) -> None:
        self.window_sec = float(window_sec)
        self.l2_window_sec = float(l2_window_sec)
        self.max_hosts = int(max_hosts)
        self._src_events: collections.OrderedDict[str, collections.deque[tuple[float, int, str]]] = collections.OrderedDict()
        self._src_port_counts: dict[str, dict[int, int]] = {}
        self._src_ip_counts: dict[str, dict[str, int]] = {}
        self._pair_events: collections.OrderedDict[tuple[str, str], collections.deque[float]] = collections.OrderedDict()
        self._ip_macs: collections.OrderedDict[str, dict[bytes, float]] = collections.OrderedDict()
        self._ot_fc_baseline: collections.OrderedDict[tuple[str, str], set[int]] = collections.OrderedDict()

    def _prune_src(self, src_ip: str, now: float) -> collections.deque[tuple[float, int, str]]:
        q = self._src_events.get(src_ip)
        if q is None:
            q = collections.deque()
            self._src_events[src_ip] = q
            self._src_port_counts[src_ip] = {}
            self._src_ip_counts[src_ip] = {}
            while len(self._src_events) > self.max_hosts:
                evicted_ip, _ = self._src_events.popitem(last=False)
                self._src_port_counts.pop(evicted_ip, None)
                self._src_ip_counts.pop(evicted_ip, None)
        else:
            self._src_events.move_to_end(src_ip)
        port_counts = self._src_port_counts[src_ip]
        ip_counts = self._src_ip_counts[src_ip]
        cutoff = now - self.window_sec
        while q and q[0][0] < cutoff:
            _, old_port, old_dst = q.popleft()
            pc = port_counts.get(old_port, 0)
            if pc <= 1:
                port_counts.pop(old_port, None)
            else:
                port_counts[old_port] = pc - 1
            ic = ip_counts.get(old_dst, 0)
            if ic <= 1:
                ip_counts.pop(old_dst, None)
            else:
                ip_counts[old_dst] = ic - 1
        return q

    def _prune_pair(self, key: tuple[str, str], now: float) -> collections.deque[float]:
        q = self._pair_events.get(key)
        if q is None:
            q = collections.deque()
            self._pair_events[key] = q
            while len(self._pair_events) > self.max_hosts * 2:
                self._pair_events.popitem(last=False)
        else:
            self._pair_events.move_to_end(key)
        cutoff = now - self.window_sec
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def _prune_macs(self, ip: str, now: float) -> dict[bytes, float]:
        mapping = self._ip_macs.get(ip)
        if mapping is None:
            mapping = {}
            self._ip_macs[ip] = mapping
            while len(self._ip_macs) > self.max_hosts:
                self._ip_macs.popitem(last=False)
        else:
            self._ip_macs.move_to_end(ip)
        cutoff = now - self.l2_window_sec
        stale = [mac for mac, ts in mapping.items() if ts < cutoff]
        for mac in stale:
            del mapping[mac]
        return mapping

    def record_packet_l2(self, ip: str, mac: bytes | None, timestamp: float) -> None:
        if not ip or not mac or len(mac) != 6:
            return
        mapping = self._prune_macs(ip, timestamp)
        mapping[mac] = timestamp

    def record_flow_start(self, src_ip: str, dst_ip: str, dst_port: int, timestamp: float) -> None:
        src_q = self._prune_src(src_ip, timestamp)
        port_int = int(dst_port)
        src_q.append((timestamp, port_int, dst_ip))
        port_counts = self._src_port_counts[src_ip]
        port_counts[port_int] = port_counts.get(port_int, 0) + 1
        ip_counts = self._src_ip_counts[src_ip]
        ip_counts[dst_ip] = ip_counts.get(dst_ip, 0) + 1
        pair_q = self._prune_pair((src_ip, dst_ip), timestamp)
        pair_q.append(timestamp)

    def l2_mac_ip_changes(self, src_ip: str, dst_ip: str, timestamp: float) -> float:
        src_macs = self._prune_macs(src_ip, timestamp) if src_ip in self._ip_macs else {}
        dst_macs = self._prune_macs(dst_ip, timestamp) if dst_ip in self._ip_macs else {}
        return float(max(0, len(src_macs) - 1) + max(0, len(dst_macs) - 1))

    def snapshot(self, src_ip: str, dst_ip: str, timestamp: float) -> tuple[float, float, float, float]:
        self._prune_src(src_ip, timestamp)
        pair_q = self._prune_pair((src_ip, dst_ip), timestamp)
        uniq_ports = float(len(self._src_port_counts.get(src_ip, ())))
        uniq_ips = float(len(self._src_ip_counts.get(src_ip, ())))
        pair_rate = float(len(pair_q) / max(self.window_sec, 1e-6))
        l2_changes = self.l2_mac_ip_changes(src_ip, dst_ip, timestamp)
        return uniq_ports, uniq_ips, pair_rate, l2_changes

    def score_and_update_ot_func_codes(self, src_ip: str, dst_ip: str, func_codes: set[int]) -> float:
        if not func_codes:
            return 0.0
        key = (src_ip, dst_ip)
        seen = self._ot_fc_baseline.get(key)
        if seen is None:
            novelty = 1.0
            self._ot_fc_baseline[key] = set(func_codes)
            while len(self._ot_fc_baseline) > self.max_hosts:
                self._ot_fc_baseline.popitem(last=False)
        else:
            self._ot_fc_baseline.move_to_end(key)
            novel = func_codes - seen
            novelty = float(len(novel) / len(func_codes))
            seen.update(func_codes)
        return novelty


class PacketParseResult(tuple):
    """8-tuple for backward compatibility with attribute extensions for header length & v4 L2/OT fields."""

    def __new__(
        cls,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: int,
        length: int,
        tcp_flags: int,
        win_size: int,
        header_len: int = 20,
        l4_payload_len: int = 0,
        src_mac: bytes | None = None,
        ot_func_code: int | None = None,
        ot_is_read: bool = False,
        ot_is_write: bool = False,
    ):
        obj = super().__new__(
            cls,
            (src_ip, dst_ip, src_port, dst_port, proto, length, tcp_flags, win_size),
        )
        obj.src_ip = src_ip
        obj.dst_ip = dst_ip
        obj.src_port = src_port
        obj.dst_port = dst_port
        obj.proto = proto
        obj.length = length
        obj.tcp_flags = tcp_flags
        obj.win_size = win_size
        obj.header_len = header_len
        obj.l4_payload_len = l4_payload_len
        obj.src_mac = src_mac
        obj.ot_func_code = ot_func_code
        obj.ot_is_read = ot_is_read
        obj.ot_is_write = ot_is_write
        return obj


class FlowRecord:
    """Tracks state and packet dynamics for a single bidirectional communication flow."""

    def __init__(self, key: Tuple[str, str, int, int, int], is_forward: bool, timestamp: float):
        self.key = key
        self.start_time = timestamp
        self.last_time = timestamp
        self.is_forward_init = is_forward

        # Packet and Byte counters
        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.fwd_header_bytes = 0
        self.bwd_header_bytes = 0

        # Packet length histories
        self.fwd_lengths: List[int] = []
        self.bwd_lengths: List[int] = []

        # Inter-arrival times (seconds)
        self.fwd_iats: List[float] = []
        self.bwd_iats: List[float] = []
        self.flow_iats: List[float] = []
        self.last_fwd_time: Optional[float] = None
        self.last_bwd_time: Optional[float] = None

        # TCP Flag counters
        self.fin_count = 0
        self.syn_count = 0
        self.rst_count = 0
        self.psh_count = 0
        self.ack_count = 0
        self.urg_count = 0

        # TCP Teardown State Tracking
        self.fin_fwd = False
        self.fin_bwd = False
        self.rst_seen = False

        # TCP Window bytes
        self.init_win_bytes_fwd = 0
        self.init_win_bytes_bwd = 0

        # Phase 4: Interim early evaluation tracking
        self.interim_eval_count = 0
        self.last_interim_eval_time = timestamp

        # Track 3 (v4): L4 payload / OT / CPS telemetry
        self.zero_payload_packets = 0
        self.ot_read_ops = 0
        self.ot_write_ops = 0
        self.ot_func_codes: set[int] = set()
        self.physical_residual_score = 0.0
        self.actuation_safety_conflict = 0.0

    def update(
        self,
        length: int,
        is_fwd: bool,
        tcp_flags: int,
        win_size: int,
        timestamp: float,
        header_len: int = 20,
        l4_payload_len: int | None = None,
        ot_func_code: int | None = None,
        ot_is_read: bool = False,
        ot_is_write: bool = False,
    ) -> None:
        """Update flow metrics with an incoming packet."""
        dt = timestamp - self.last_time
        if dt > 0:
            self.flow_iats.append(dt)
        self.last_time = timestamp

        eff_payload_len = max(0, int(length) - int(header_len)) if l4_payload_len is None else max(0, int(l4_payload_len))
        if eff_payload_len == 0:
            self.zero_payload_packets += 1
        if ot_func_code is not None:
            self.ot_func_codes.add(int(ot_func_code))
        if ot_is_read:
            self.ot_read_ops += 1
        if ot_is_write:
            self.ot_write_ops += 1

        if is_fwd:
            self.fwd_packets += 1
            self.fwd_bytes += length
            self.fwd_lengths.append(length)
            self.fwd_header_bytes += header_len
            if tcp_flags & 0x01: self.fin_fwd = True
            if tcp_flags & 0x04: self.rst_seen = True
            if self.last_fwd_time is not None:
                self.fwd_iats.append(timestamp - self.last_fwd_time)
            self.last_fwd_time = timestamp
            if self.fwd_packets == 1:
                self.init_win_bytes_fwd = win_size
        else:
            self.bwd_packets += 1
            self.bwd_bytes += length
            self.bwd_lengths.append(length)
            self.bwd_header_bytes += header_len
            if tcp_flags & 0x01: self.fin_bwd = True
            if tcp_flags & 0x04: self.rst_seen = True
            if self.last_bwd_time is not None:
                self.bwd_iats.append(timestamp - self.last_bwd_time)
            self.last_bwd_time = timestamp
            if self.bwd_packets == 1:
                self.init_win_bytes_bwd = win_size

        # Memory safeguard: bound history lists under volumetric flood
        if len(self.flow_iats) > 2000:
            self.flow_iats = self.flow_iats[-1000:]
        if len(self.fwd_lengths) > 2000:
            self.fwd_lengths = self.fwd_lengths[-1000:]
        if len(self.bwd_lengths) > 2000:
            self.bwd_lengths = self.bwd_lengths[-1000:]
        if len(self.fwd_iats) > 2000:
            self.fwd_iats = self.fwd_iats[-1000:]
        if len(self.bwd_iats) > 2000:
            self.bwd_iats = self.bwd_iats[-1000:]

        # Update flags (TCP standard bits: FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32)
        if tcp_flags & 0x01: self.fin_count += 1
        if tcp_flags & 0x02: self.syn_count += 1
        if tcp_flags & 0x04: self.rst_count += 1
        if tcp_flags & 0x08: self.psh_count += 1
        if tcp_flags & 0x10: self.ack_count += 1
        if tcp_flags & 0x20: self.urg_count += 1

    def to_feature_dict(
        self,
        context_tracker: FlowContextTracker | None = None,
    ) -> Dict[str, Any]:
        """Convert accumulated flow statistics to the 32 standard CICFlowMeter + 14 v4 CPS features."""
        duration_us = max(0.0, (self.last_time - self.start_time) * 1e6)
        total_packets = self.fwd_packets + self.bwd_packets
        total_bytes = self.fwd_bytes + self.bwd_bytes

        fwd_mean = (sum(self.fwd_lengths) / len(self.fwd_lengths)) if self.fwd_lengths else 0.0
        fwd_std = math.sqrt(sum((x - fwd_mean) ** 2 for x in self.fwd_lengths) / len(self.fwd_lengths)) if len(self.fwd_lengths) > 1 else 0.0

        bwd_mean = (sum(self.bwd_lengths) / len(self.bwd_lengths)) if self.bwd_lengths else 0.0
        bwd_std = math.sqrt(sum((x - bwd_mean) ** 2 for x in self.bwd_lengths) / len(self.bwd_lengths)) if len(self.bwd_lengths) > 1 else 0.0

        all_lengths = self.fwd_lengths + self.bwd_lengths
        flow_len_mean = (sum(all_lengths) / len(all_lengths)) if all_lengths else 0.0
        flow_len_std = math.sqrt(sum((x - flow_len_mean) ** 2 for x in all_lengths) / len(all_lengths)) if len(all_lengths) > 1 else 0.0

        flow_iat_mean = (sum(self.flow_iats) / len(self.flow_iats) * 1e6) if self.flow_iats else 0.0
        flow_iat_std = (math.sqrt(sum((x * 1e6 - flow_iat_mean) ** 2 for x in self.flow_iats) / len(self.flow_iats))) if len(self.flow_iats) > 1 else 0.0
        flow_iat_max = (max(self.flow_iats) * 1e6) if self.flow_iats else 0.0
        flow_iat_min = (min(self.flow_iats) * 1e6) if self.flow_iats else 0.0

        fwd_iat_mean = (sum(self.fwd_iats) / len(self.fwd_iats) * 1e6) if self.fwd_iats else 0.0
        fwd_iat_std = (math.sqrt(sum((x * 1e6 - fwd_iat_mean) ** 2 for x in self.fwd_iats) / len(self.fwd_iats))) if len(self.fwd_iats) > 1 else 0.0
        fwd_iat_max = (max(self.fwd_iats) * 1e6) if self.fwd_iats else 0.0
        fwd_iat_min = (min(self.fwd_iats) * 1e6) if self.fwd_iats else 0.0

        bwd_iat_mean = (sum(self.bwd_iats) / len(self.bwd_iats) * 1e6) if self.bwd_iats else 0.0
        bwd_iat_std = (math.sqrt(sum((x * 1e6 - bwd_iat_mean) ** 2 for x in self.bwd_iats) / len(self.bwd_iats))) if len(self.bwd_iats) > 1 else 0.0
        bwd_iat_max = (max(self.bwd_iats) * 1e6) if self.bwd_iats else 0.0
        bwd_iat_min = (min(self.bwd_iats) * 1e6) if self.bwd_iats else 0.0

        # Safe rate calculation: for single-packet or sub-millisecond flows, avoid epsilon division blowup
        if total_packets <= 1 or duration_us <= 0.0:
            flow_bytes_per_sec = 0.0
            flow_pkts_per_sec = 0.0
        else:
            duration_sec = duration_us / 1e6
            rate_duration_sec = max(1e-3, duration_sec)
            flow_bytes_per_sec = total_bytes / rate_duration_sec
            flow_pkts_per_sec = total_packets / rate_duration_sec

        flow_bytes_ratio = float(self.fwd_bytes / max(1, total_bytes))
        avg_pkt_sz = float(total_bytes / max(1, total_packets))

        # Behavioral active / idle timing: idle periods are flow inter-arrival gaps >= 1.0s (1,000,000 us)
        idle_times_us = [dt * 1e6 for dt in self.flow_iats if dt >= 1.0]
        idle_mean = float(sum(idle_times_us) / len(idle_times_us)) if idle_times_us else 0.0
        total_idle_us = sum(idle_times_us)
        active_time_us = max(0.0, duration_us - total_idle_us)
        active_segments = len(idle_times_us) + 1
        active_mean = float(active_time_us / active_segments) if duration_us > 0.0 else 0.0

        fwd_hdr_len = float(self.fwd_header_bytes if self.fwd_header_bytes > 0 else self.fwd_packets * 20)
        bwd_hdr_len = float(self.bwd_header_bytes if self.bwd_header_bytes > 0 else self.bwd_packets * 20)

        src_ip = str(self.key[0])
        dst_ip = str(self.key[1])
        src_port = int(self.key[2])
        dst_port = int(self.key[3])
        proto = int(self.key[4])

        pkt_len_cv = float(flow_len_std / max(flow_len_mean, 1e-6)) if flow_len_mean > 0.0 else 0.0
        zero_payload_ratio = float(self.zero_payload_packets / max(1, total_packets))
        if len(self.flow_iats) >= 2 and flow_iat_mean > 0.0:
            iat_cv = flow_iat_std / max(flow_iat_mean, 1e-6)
            iat_periodicity = float(1.0 / (1.0 + max(0.0, iat_cv)))
        else:
            iat_periodicity = 0.0

        total_ot_ops = self.ot_read_ops + self.ot_write_ops
        ics_write_ratio = float(self.ot_write_ops / total_ot_ops) if total_ot_ops > 0 else 0.0

        if context_tracker is not None:
            uniq_ports, uniq_ips, pair_rate, l2_changes = context_tracker.snapshot(
                src_ip, dst_ip, float(self.last_time)
            )
            fc_novelty = context_tracker.score_and_update_ot_func_codes(
                src_ip, dst_ip, self.ot_func_codes
            )
        else:
            uniq_ports, uniq_ips, pair_rate, l2_changes, fc_novelty = 0.0, 0.0, 0.0, 0.0, 0.0

        return {
            # Canonical feature names (32 features)
            "flow_duration": float(duration_us),
            "total_fwd_packets": float(self.fwd_packets),
            "total_bwd_packets": float(self.bwd_packets),
            "total_fwd_bytes": float(self.fwd_bytes),
            "total_bwd_bytes": float(self.bwd_bytes),
            "packets_per_sec": float(flow_pkts_per_sec),
            "bytes_per_sec": float(flow_bytes_per_sec),
            "fwd_packet_length_mean": float(fwd_mean),
            "bwd_packet_length_mean": float(bwd_mean),
            "packet_length_mean": float(flow_len_mean),
            "packet_length_std": float(flow_len_std),
            "packet_length_max": float(max(all_lengths)) if all_lengths else 0.0,
            "packet_length_min": float(min(all_lengths)) if all_lengths else 0.0,
            "avg_pkt_size": avg_pkt_sz,
            "syn_flag_count": float(self.syn_count),
            "ack_flag_count": float(self.ack_count),
            "rst_flag_count": float(self.rst_count),
            "fin_flag_count": float(self.fin_count),
            "psh_flag_count": float(self.psh_count),
            "urg_flag_count": float(self.urg_count),
            "init_win_bytes_fwd": float(self.init_win_bytes_fwd),
            "init_win_bytes_bwd": float(self.init_win_bytes_bwd),
            "flow_iat_mean": float(flow_iat_mean),
            "flow_iat_std": float(flow_iat_std),
            "flow_iat_max": float(flow_iat_max),
            "fwd_iat_mean": float(fwd_iat_mean),
            "fwd_header_len": fwd_hdr_len,
            "bwd_header_len": bwd_hdr_len,
            "down_up_ratio": float(self.bwd_packets / max(1, self.fwd_packets)),
            "flow_bytes_ratio": flow_bytes_ratio,
            "active_mean": active_mean,
            "idle_mean": idle_mean,
            # Track 3 (v4): 14 PCAP-native Temporal, L2 & CPS/OT-ICS features
            "transport_proto_code": transport_proto_code(proto),
            "dst_port_category": dst_port_category(dst_port),
            "src_unique_dst_ports_win": uniq_ports,
            "src_unique_dst_ips_win": uniq_ips,
            "host_pair_flow_rate_win": pair_rate,
            "zero_payload_pkt_ratio": zero_payload_ratio,
            "pkt_len_cv": pkt_len_cv,
            "iat_periodicity_score": iat_periodicity,
            "is_ics_ot_port": is_ics_ot_port(src_port, dst_port),
            "l2_mac_ip_changes_win": l2_changes,
            "ics_write_vs_read_ratio": ics_write_ratio,
            "ics_func_code_novelty": fc_novelty,
            "physical_residual_score": float(self.physical_residual_score),
            "actuation_safety_conflict": float(self.actuation_safety_conflict),
            # Correlation & identification metadata
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": float(src_port),
            "dst_port": float(dst_port),
            "proto": float(proto),
            "start_time": float(self.start_time),
            "last_time": float(self.last_time),
            # CICFlowMeter aliases for tabular compatibility
            "Destination Port": float(dst_port),
            "Flow Duration": float(duration_us),
            "Total Fwd Packets": float(self.fwd_packets),
            "Total Backward Packets": float(self.bwd_packets),
            "Total Length of Fwd Packets": float(self.fwd_bytes),
            "Total Length of Bwd Packets": float(self.bwd_bytes),
            "Flow Bytes/s": float(flow_bytes_per_sec),
            "Flow Packets/s": float(flow_pkts_per_sec),
            "Init_Win_bytes_forward": float(self.init_win_bytes_fwd),
            "Init_Win_bytes_backward": float(self.init_win_bytes_bwd),
        }


class LiveFlowSniffer:
    """Live network flow collector with raw packet capture and timeout-driven flow flushing."""

    def __init__(
        self,
        idle_timeout_sec: float = 15.0,
        active_timeout_sec: float = 120.0,
        on_flow_flushed: Optional[Callable[[Dict[str, float]], None]] = None,
    ):
        self.idle_timeout = idle_timeout_sec
        self.active_timeout = active_timeout_sec
        self.on_flow_flushed = on_flow_flushed

        self._active_flows: Dict[Tuple[str, str, int, int, int], FlowRecord] = {}
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._raw_socket: Optional[socket.socket] = None

        # Statistics
        self.total_packets_captured = 0
        self.total_flows_flushed = 0
        self.last_capture_mode = "idle"

        # Phase 2: TCP Teardown & Trailing ACK absorption (TIME_WAIT)
        self.time_wait_sec = 2.0
        self._closed_flows: collections.OrderedDict[Tuple[str, str, int, int, int], float] = collections.OrderedDict()
        self.max_closed_flows = 10000
        self.total_teardown_acks_absorbed = 0

        # Phase 4: Early Flow Anomaly Detection & Micro-Windows
        self.early_packet_threshold = 10
        self.interim_time_interval = 5.0
        self.total_interim_evals = 0

        # Memory safeguard: maximum concurrent active flows
        self.max_active_flows = int(os.getenv("CG_MAX_ACTIVE_FLOWS", "50000"))

        # Track 3 (v4): Sliding-window cross-flow, L2 MAC-IP & OT baseline context
        self.context_tracker = FlowContextTracker()
        self.physical_score_provider: Optional[Callable[[], Tuple[float, float]]] = None
        self.bound_host: Optional[str] = None
        self._scapy_sniffer: Any = None

    def _finalize_flow_features(self, flow: FlowRecord, *, is_interim: bool = False) -> Dict[str, Any]:
        """Extract canonical flow dict and enrich OT flows with live physical-twin risk scores."""
        feat = flow.to_feature_dict(context_tracker=self.context_tracker)
        feat["is_interim"] = 1.0 if is_interim else 0.0
        if is_interim:
            feat["interim_eval_count"] = float(flow.interim_eval_count)
        feat["session_id"] = (
            f"{flow.key[0]}:{flow.key[2]}->{flow.key[1]}:{flow.key[3]}@{flow.start_time}"
        )
        if self.physical_score_provider is not None and float(feat.get("is_ics_ot_port", 0.0)) > 0.5:
            try:
                res, conf = self.physical_score_provider()
                feat["physical_residual_score"] = float(res)
                feat["actuation_safety_conflict"] = float(conf)
            except Exception as exc:
                logger.debug("Physical score provider error: %s", exc)
        return feat

    def _register_closed_flow(
        self,
        fwd_key: Tuple[str, str, int, int, int],
        rev_key: Tuple[str, str, int, int, int],
        timestamp: float,
    ) -> None:
        """Register closed 5-tuple in bounded LRU cache to absorb trailing teardown packets."""
        self._closed_flows[fwd_key] = timestamp
        self._closed_flows[rev_key] = timestamp
        while len(self._closed_flows) > self.max_closed_flows:
            self._closed_flows.popitem(last=False)

    def parse_ipv4_packet(
        self,
        data: bytes,
        has_ethernet: Optional[bool] = None,
    ) -> Optional[PacketParseResult]:
        """Parse raw Ethernet/IP frame into packet dynamics.
        
        Returns: PacketParseResult (unpacks as 8-tuple for backwards compatibility, with .header_len).
        """
        if len(data) < 20:
            return None

        # Detect and skip Ethernet header (14 bytes) safely
        offset = 0
        if has_ethernet is True:
            offset = 14
        elif has_ethernet is False:
            offset = 0
        else:
            # Auto-detection: safely differentiate between Ethernet+IPv4 and raw IPv4 (e.g. 8.0.x.x IPs)
            if len(data) >= 34 and data[12:14] == b"\x08\x00" and ((data[14] >> 4) == 4):
                eth_ip_len = struct.unpack("!H", data[16:18])[0]
                raw_ip_len = struct.unpack("!H", data[2:4])[0] if ((data[0] >> 4) == 4) else -1
                if len(data) == eth_ip_len + 14 or (raw_ip_len != len(data) and eth_ip_len <= len(data) - 14):
                    offset = 14
                elif raw_ip_len == len(data):
                    offset = 0
                else:
                    offset = 14

        src_mac = data[6:12] if offset >= 14 and len(data) >= 14 else None

        ip_header = data[offset:offset + 20]
        if len(ip_header) < 20:
            return None

        version_ihl = ip_header[0]
        version = version_ihl >> 4
        if version != 4:
            return None
        ihl = (version_ihl & 0x0F) * 4
        if ihl < 20 or len(data) < offset + ihl:
            return None

        total_length = struct.unpack("!H", ip_header[2:4])[0]
        proto = ip_header[9]
        src_ip = socket.inet_ntoa(ip_header[12:16])
        dst_ip = socket.inet_ntoa(ip_header[16:20])

        payload_offset = offset + ihl
        src_port, dst_port, tcp_flags, win_size = 0, 0, 0, 0
        transport_hdr_len = 0

        if proto == 6 and len(data) >= payload_offset + 20:  # TCP
            tcp_header = data[payload_offset:payload_offset + 20]
            src_port, dst_port = struct.unpack("!HH", tcp_header[0:4])
            tcp_flags = tcp_header[13]
            win_size = struct.unpack("!H", tcp_header[14:16])[0]
            data_offset = (tcp_header[12] >> 4) * 4
            transport_hdr_len = max(20, data_offset)
        elif proto == 17 and len(data) >= payload_offset + 8:  # UDP
            udp_header = data[payload_offset:payload_offset + 8]
            src_port, dst_port = struct.unpack("!HH", udp_header[0:4])
            transport_hdr_len = 8
        elif proto == 1 and len(data) >= payload_offset + 4:  # ICMP
            icmp_header = data[payload_offset:payload_offset + 4]
            icmp_type, icmp_code = struct.unpack("!BB", icmp_header[0:2])
            src_port, dst_port = int(icmp_type), int(icmp_code)
            transport_hdr_len = 8
        else:
            return None

        header_len = ihl + transport_hdr_len
        ip_end = min(len(data), offset + total_length) if total_length >= header_len else len(data)
        l4_start = offset + header_len
        l4_payload = data[l4_start:ip_end] if ip_end > l4_start else b""
        l4_payload_len = max(0, total_length - header_len) if total_length > 0 else len(l4_payload)
        ot_fc, ot_read, ot_write = parse_ot_payload(src_port, dst_port, l4_payload)
        return PacketParseResult(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            total_length,
            tcp_flags,
            win_size,
            header_len=header_len,
            l4_payload_len=l4_payload_len,
            src_mac=src_mac,
            ot_func_code=ot_fc,
            ot_is_read=ot_read,
            ot_is_write=ot_write,
        )

    @staticmethod
    def parse_arp_packet(arp_payload: bytes, src_mac: bytes | None = None) -> tuple[str, str, bytes] | None:
        """Parse an Ethernet ARP payload (28+ bytes) into ``(sender_ip, target_ip, sender_mac)``."""
        if len(arp_payload) < 28:
            return None
        htype, ptype, hlen, plen = struct.unpack("!HHBB", arp_payload[:6])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            return None
        sender_mac = arp_payload[8:14]
        sender_ip = socket.inet_ntoa(arp_payload[14:18])
        target_ip = socket.inet_ntoa(arp_payload[24:28])
        return sender_ip, target_ip, (sender_mac if len(sender_mac) == 6 else (src_mac or b""))

    def process_packet(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: int,
        length: int,
        tcp_flags: int = 0,
        win_size: int = 0,
        timestamp: Optional[float] = None,
        header_len: int = 20,
        *,
        l4_payload_len: int | None = None,
        src_mac: bytes | None = None,
        ot_func_code: int | None = None,
        ot_is_read: bool = False,
        ot_is_write: bool = False,
    ) -> None:
        """Process a parsed packet into the flow aggregation table."""
        # Filter LAN multicast, broadcast, and device discovery noise (mDNS, SSDP, LLMNR, NetBIOS)
        if (
            dst_ip.startswith(("224.", "225.", "226.", "227.", "228.", "229.", "230.", "231.",
                               "232.", "233.", "234.", "235.", "236.", "237.", "238.", "239."))
            or dst_ip == "255.255.255.255"
            or dst_ip.endswith(".255")
            or dst_port in (5353, 1900, 5355, 3702, 137, 138)
            or src_port in (5353, 1900, 5355, 3702, 137, 138)
        ):
            return

        now = timestamp or time.time()
        # Canonical directional key
        fwd_key = (src_ip, dst_ip, src_port, dst_port, proto)
        rev_key = (dst_ip, src_ip, dst_port, src_port, proto)

        # Phase 2: Absorb trailing teardown ACKs of recently closed flows before creating any ghost flow
        with self._lock:
            self.total_packets_captured += 1
            if src_mac is not None:
                self.context_tracker.record_packet_l2(src_ip, src_mac, now)
            if fwd_key not in self._active_flows and rev_key not in self._active_flows:
                closed_time = self._closed_flows.get(fwd_key) or self._closed_flows.get(rev_key)
                if closed_time is not None and (now - closed_time) <= self.time_wait_sec:
                    # Pure ACK without SYN (or retransmitted FIN) belonging to a closed flow is absorbed
                    if (tcp_flags & 0x10) and not (tcp_flags & 0x02):
                        self.total_teardown_acks_absorbed += 1
                        logger.debug("Absorbed trailing teardown ACK for recently closed flow %s", fwd_key)
                        return

        flushed_features = None
        interim_features = None
        with self._lock:
            if fwd_key in self._active_flows:
                flow = self._active_flows[fwd_key]
                flow.update(
                    length, is_fwd=True, tcp_flags=tcp_flags, win_size=win_size, timestamp=now,
                    header_len=header_len, l4_payload_len=l4_payload_len,
                    ot_func_code=ot_func_code, ot_is_read=ot_is_read, ot_is_write=ot_is_write,
                )
            elif rev_key in self._active_flows:
                flow = self._active_flows[rev_key]
                flow.update(
                    length, is_fwd=False, tcp_flags=tcp_flags, win_size=win_size, timestamp=now,
                    header_len=header_len, l4_payload_len=l4_payload_len,
                    ot_func_code=ot_func_code, ot_is_read=ot_is_read, ot_is_write=ot_is_write,
                )
            else:
                if len(self._active_flows) >= self.max_active_flows:
                    # Bounded table protection: evict oldest 5% of active flows
                    evict_count = max(1, self.max_active_flows // 20)
                    oldest_keys = list(self._active_flows.keys())[:evict_count]
                    for old_k in oldest_keys:
                        self._active_flows.pop(old_k, None)
                self.context_tracker.record_flow_start(src_ip, dst_ip, dst_port, now)
                flow = FlowRecord(fwd_key, is_forward=True, timestamp=now)
                flow.update(
                    length, is_fwd=True, tcp_flags=tcp_flags, win_size=win_size, timestamp=now,
                    header_len=header_len, l4_payload_len=l4_payload_len,
                    ot_func_code=ot_func_code, ot_is_read=ot_is_read, ot_is_write=ot_is_write,
                )
                self._active_flows[fwd_key] = flow

            # TCP stateful connection termination check:
            # - Immediate flush on RST (connection aborted)
            # - Immediate flush on bidirectional completion (both forward and backward FIN seen)
            # - Flush on unidirectional teardown if flow never established reverse traffic (bwd_packets == 0 and fin_fwd)
            should_flush = False
            if flow.rst_seen:
                should_flush = True
            elif flow.fin_fwd and flow.fin_bwd:
                should_flush = True
            elif flow.bwd_packets == 0 and flow.fin_fwd:
                should_flush = True

            if should_flush:
                flow_key = fwd_key if fwd_key in self._active_flows else rev_key
                flow_to_flush = self._active_flows.pop(flow_key, None)
                if flow_to_flush:
                    self.total_flows_flushed += 1
                    flushed_features = self._finalize_flow_features(flow_to_flush, is_interim=False)
                    self._register_closed_flow(fwd_key, rev_key, now)
            else:
                # Phase 4: Early-stage flow anomaly classification & micro-windows
                total_pkts = flow.fwd_packets + flow.bwd_packets
                is_early_stage = (flow.interim_eval_count == 0 and total_pkts >= self.early_packet_threshold)
                is_micro_window = (
                    (now - flow.last_interim_eval_time) >= self.interim_time_interval
                    and total_pkts > flow.interim_eval_count * self.early_packet_threshold
                )
                if is_early_stage or is_micro_window:
                    flow.interim_eval_count += 1
                    flow.last_interim_eval_time = now
                    self.total_interim_evals += 1
                    interim_features = self._finalize_flow_features(flow, is_interim=True)

        # Dispatch outside the lock to prevent stalling packet ingestion
        to_dispatch = []
        if flushed_features:
            to_dispatch.append(flushed_features)
        elif interim_features:
            to_dispatch.append(interim_features)

        if to_dispatch and self.on_flow_flushed:
            for feat in to_dispatch:
                try:
                    self.on_flow_flushed(feat)
                except Exception as exc:
                    logger.error("Error dispatching flow to pipeline: %s", exc)

    def _flush_flow_internal(self, key: Tuple[str, str, int, int, int]) -> Optional[Dict[str, float]]:
        rev_key = (key[1], key[0], key[3], key[2], key[4])
        with self._lock:
            flow = self._active_flows.pop(key, None)
            if not flow:
                return None
            self.total_flows_flushed += 1
            features = self._finalize_flow_features(flow, is_interim=False)
            self._register_closed_flow(key, rev_key, time.time())

        if self.on_flow_flushed:
            try:
                self.on_flow_flushed(features)
            except Exception as exc:
                logger.error("Error dispatching flushed flow to pipeline: %s", exc)
        return features

    def flush_expired_flows(self, now: Optional[float] = None) -> List[Dict[str, float]]:
        """Flush flows that have exceeded active or idle timeout thresholds."""
        cur_time = now or time.time()
        to_dispatch: List[Dict[str, float]] = []

        with self._lock:
            expired_keys = []
            for key, flow in self._active_flows.items():
                if (cur_time - flow.last_time >= self.idle_timeout) or (cur_time - flow.start_time >= self.active_timeout):
                    expired_keys.append(key)

            for key in expired_keys:
                rev_key = (key[1], key[0], key[3], key[2], key[4])
                flow = self._active_flows.pop(key, None)
                if flow:
                    self.total_flows_flushed += 1
                    feat = self._finalize_flow_features(flow, is_interim=False)
                    to_dispatch.append(feat)
                    self._register_closed_flow(key, rev_key, cur_time)

        # Dispatch outside the lock
        if self.on_flow_flushed:
            for feat in to_dispatch:
                try:
                    self.on_flow_flushed(feat)
                except Exception as exc:
                    logger.error("Error dispatching flushed flow to pipeline: %s", exc)

        return to_dispatch

    def start_capture(self, host: str = "0.0.0.0", port_filter: Optional[int] = None) -> bool:
        """Start background packet listener thread using raw sockets (requires admin/root)."""
        if self._running:
            return True

        self._running = True
        scapy_iface = os.getenv("CG_SNIFFER_IFACE", "").strip()
        if scapy_iface and (host in ("0.0.0.0", "")):
            try:
                import scapy.all as scapy  # type: ignore[import-untyped]

                if scapy_iface.lower() == "auto" and platform.system().lower() == "windows":
                    resolved = ""
                    try:
                        from scapy.arch.windows import get_windows_if_list  # type: ignore[import-untyped]
                        for info in get_windows_if_list():
                            desc = str(info.get("description", "")).lower()
                            ips = [str(ip) for ip in (info.get("ips") or []) if "." in str(ip)]
                            if "plcsim" in desc and ips:
                                resolved = str(info.get("name", ""))
                                break
                    except Exception:
                        resolved = ""
                    scapy_iface = resolved

                if scapy_iface:
                    def _on_scapy_pkt(pkt_obj: Any) -> None:
                        if not self._running:
                            return
                        raw_bytes = bytes(pkt_obj)
                        if len(raw_bytes) >= 42 and raw_bytes[12:14] == b"\x08\x06":
                            arp_parsed = self.parse_arp_packet(raw_bytes[14:], src_mac=raw_bytes[6:12])
                            if arp_parsed is not None:
                                sender_ip, target_ip, sender_mac = arp_parsed
                                self.process_packet(
                                    sender_ip,
                                    target_ip,
                                    0,
                                    0,
                                    0,
                                    len(raw_bytes) - 14,
                                    header_len=len(raw_bytes) - 14,
                                    l4_payload_len=0,
                                    src_mac=sender_mac,
                                )
                            return
                        pkt = self.parse_ipv4_packet(raw_bytes, has_ethernet=True)
                        if pkt is None:
                            return
                        src_ip, dst_ip, src_port, dst_port, proto, length, tcp_flags, win_size = pkt
                        if port_filter and (src_port != port_filter and dst_port != port_filter):
                            return
                        self.process_packet(
                            src_ip, dst_ip, src_port, dst_port, proto, length,
                            tcp_flags=tcp_flags, win_size=win_size,
                            header_len=getattr(pkt, "header_len", 20),
                            l4_payload_len=getattr(pkt, "l4_payload_len", None),
                            src_mac=getattr(pkt, "src_mac", None),
                            ot_func_code=getattr(pkt, "ot_func_code", None),
                            ot_is_read=getattr(pkt, "ot_is_read", False),
                            ot_is_write=getattr(pkt, "ot_is_write", False),
                        )

                    sniffer = scapy.AsyncSniffer(iface=scapy_iface, store=False, prn=_on_scapy_pkt)
                    sniffer.start()
                    self._scapy_sniffer = sniffer
                    self.bound_host = scapy_iface
                    self.last_capture_mode = "scapy_iface"

                    def _flush_loop() -> None:
                        while self._running:
                            time.sleep(1.0)
                            if self._running:
                                self.flush_expired_flows()

                    self._thread = threading.Thread(target=_flush_loop, daemon=True, name="CyberGuard-ScapyFlush")
                    self._thread.start()
                    logger.info("Live packet sniffer started via Scapy on iface=%s", scapy_iface)
                    return True
            except Exception as scapy_err:
                logger.warning("Scapy capture on %s unavailable (%s); falling back to raw socket.", scapy_iface, scapy_err)
                self._scapy_sniffer = None

        try:
            if platform.system().lower() == "windows":
                # Windows raw IP socket with explicit override or active adapter discovery
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                candidates = []
                if host and host != "0.0.0.0":
                    candidates.append(host)
                else:
                    env_host = os.getenv("CG_SNIFFER_HOST", "").strip()
                    if env_host:
                        candidates.append(env_host)
                    try:
                        cand_ip = socket.gethostbyname(socket.gethostname())
                        if cand_ip and cand_ip != "127.0.0.1" and cand_ip not in candidates:
                            candidates.append(cand_ip)
                    except Exception:
                        pass
                    if "127.0.0.1" not in candidates:
                        candidates.append("127.0.0.1")

                bound_host = None
                last_err = None
                for cand in candidates:
                    try:
                        s.bind((cand, 0))
                        bound_host = cand
                        break
                    except Exception as b_err:
                        last_err = b_err
                if bound_host is None:
                    raise last_err or RuntimeError("Failed to bind Windows raw socket")
                self.bound_host = bound_host

                try:
                    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                except Exception as io_err:
                    logger.warning("Could not set SIO_RCVALL promiscuous mode on %s: %s", bound_host, io_err)
            else:
                # Linux raw socket: prefer AF_PACKET (all link-layer traffic), fallback to AF_INET IPPROTO_TCP
                if hasattr(socket, "AF_PACKET"):
                    try:
                        # ETH_P_ALL = 0x0003 captures all link-layer protocols (TCP, UDP, ICMP, etc.)
                        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
                        if host and host not in ("0.0.0.0", "127.0.0.1", ""):
                            s.bind((host, 0))
                    except PermissionError:
                        raise
                    except Exception as af_err:
                        logger.warning("AF_PACKET socket creation failed (%s), falling back to AF_INET", af_err)
                        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
                else:
                    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)

            s.settimeout(1.0)
            self._raw_socket = s
            self.last_capture_mode = "raw_socket"
        except Exception as exc:
            logger.warning("Raw socket creation failed (insufficient OS permissions or unsupported socket): %s", exc)
            if os.getenv("CG_ALLOW_SYNTHETIC_CAPTURE", "false").lower() in ("true", "1"):
                self.last_capture_mode = "synthetic_harness"
                return True
            self.last_capture_mode = "failed"
            self._running = False
            return False

        def _worker():
            last_flush_check = time.time()
            while self._running and self._raw_socket:
                try:
                    data, _ = self._raw_socket.recvfrom(65535)
                    pkt = self.parse_ipv4_packet(data)
                    if pkt:
                        src_ip, dst_ip, src_port, dst_port, proto, length, tcp_flags, win_size = pkt
                        header_len = getattr(pkt, "header_len", 20)
                        if port_filter and (src_port != port_filter and dst_port != port_filter):
                            continue
                        self.process_packet(
                            src_ip, dst_ip, src_port, dst_port, proto, length,
                            tcp_flags=tcp_flags, win_size=win_size, header_len=header_len,
                            l4_payload_len=getattr(pkt, "l4_payload_len", None),
                            src_mac=getattr(pkt, "src_mac", None),
                            ot_func_code=getattr(pkt, "ot_func_code", None),
                            ot_is_read=getattr(pkt, "ot_is_read", False),
                            ot_is_write=getattr(pkt, "ot_is_write", False),
                        )

                    now = time.time()
                    if now - last_flush_check >= 1.0:
                        self.flush_expired_flows(now=now)
                        last_flush_check = now
                except socket.timeout:
                    self.flush_expired_flows()
                except OSError as os_err:
                    if not self._running:
                        # Clean shutdown while waiting in recvfrom
                        break
                    logger.error("Live packet sniffer worker socket error: %s", os_err)
                    self._running = False
                    break
                except Exception as exc:
                    if not self._running:
                        break
                    logger.error("Live packet sniffer worker encountered fatal error: %s", exc)
                    self._running = False
                    break

        self._thread = threading.Thread(target=_worker, daemon=True, name="CyberGuard-LiveSniffer")
        self._thread.start()
        logger.info("Live packet sniffer started on %s (mode=%s)", host, self.last_capture_mode)
        return True

    def stop_capture(self) -> None:
        """Halt packet capture and flush all remaining in-flight flows."""
        self._running = False
        scapy_snf = self._scapy_sniffer
        self._scapy_sniffer = None
        if scapy_snf is not None:
            try:
                scapy_snf.stop()
            except Exception:
                pass
        sock = self._raw_socket
        self._raw_socket = None
        if sock:
            try:
                sock.close()
            except Exception:
                pass

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

        # Flush all remaining flows
        with self._lock:
            remaining_keys = list(self._active_flows.keys())
        for key in remaining_keys:
            self._flush_flow_internal(key)

        self.bound_host = None
        self.last_capture_mode = "idle"
        logger.info("Live packet sniffer stopped. Flushed all flows.")

    def get_status(self) -> Dict[str, Any]:
        """Return runtime capture and telemetry statistics."""
        with self._lock:
            active_count = len(self._active_flows)
        return {
            "is_capturing": self._running,
            "mode": self.last_capture_mode,
            "bound_host": self.bound_host,
            "active_flows": active_count,
            "total_packets_captured": self.total_packets_captured,
            "total_flows_flushed": self.total_flows_flushed,
            "idle_timeout_sec": self.idle_timeout,
            "active_timeout_sec": self.active_timeout,
            "teardown_acks_absorbed": self.total_teardown_acks_absorbed,
            "total_interim_evals": self.total_interim_evals,
            "time_wait_sec": self.time_wait_sec,
            # Frontend dashboard compatibility
            "active": self._running,
            "packets_captured": self.total_packets_captured,
            "flows_aggregated": self.total_flows_flushed,
        }



# Global default instance
default_live_sniffer = LiveFlowSniffer()
