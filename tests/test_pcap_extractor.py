"""Tests for streaming PCAP/PCAPNG 32-feature extraction and offline PCAP evaluation."""
from __future__ import annotations

import json
import socket
import struct
from pathlib import Path

import numpy as np
import pytest

from backend.detection.features import FEATURE_NAMES, extract_features_matrix
from backend.detection.live_sniffer import LiveFlowSniffer
from backend.detection.pcap_extractor import (
    export_pcap_to_npz,
    extract_pcap_flows,
)
from scripts.eval_pcap import evaluate_pcaps


def _ipv4_tcp_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    win_size: int = 64240,
    payload: bytes = b"HELLO",
    *,
    eth: bool = True,
    vlan_id: int | None = None,
) -> bytes:
    ip_total = 20 + 20 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1234,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_hdr = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        100,
        200,
        5 << 4,
        flags,
        win_size,
        0,
        0,
    )
    ip_pkt = ip_hdr + tcp_hdr + payload
    if not eth:
        return ip_pkt
    macs = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66"
    if vlan_id is not None:
        return macs + struct.pack("!HH", 0x8100, vlan_id) + b"\x08\x00" + ip_pkt
    return macs + b"\x08\x00" + ip_pkt


def _write_classic_pcap(
    path: Path,
    packets: list[tuple[float, bytes]],
    *,
    endian: str = "<",
    nano: bool = False,
    link_type: int = 1,
) -> None:
    magic = {
        ("<", False): b"\xd4\xc3\xb2\xa1",
        (">", False): b"\xa1\xb2\xc3\xd4",
        ("<", True): b"\x4d\x3c\xb2\xa1",
        (">", True): b"\xa1\xb2\x3c\x4d",
    }[(endian, nano)]
    scale = 1_000_000_000 if nano else 1_000_000
    header = magic + struct.pack(endian + "HHiiII", 2, 4, 0, 0, 65535, link_type)
    chunks = [header]
    for ts, raw in packets:
        sec = int(ts)
        subsec = int(round((ts - sec) * scale))
        chunks.append(struct.pack(endian + "IIII", sec, subsec, len(raw), len(raw)))
        chunks.append(raw)
    path.write_bytes(b"".join(chunks))


def _pcapng_block(block_type: int, payload: bytes, endian: str = "<") -> bytes:
    pad = (-len(payload)) % 4
    body = payload + (b"\x00" * pad)
    total_len = 12 + len(body)
    return struct.pack(endian + "II", block_type, total_len) + body + struct.pack(endian + "I", total_len)


def _write_pcapng(path: Path, packets: list[tuple[float, bytes]], link_type: int = 1) -> None:
    shb = _pcapng_block(0x0A0D0D0A, struct.pack("<IHHiQ", 0x1A2B3C4D, 1, 0, 0, 0xFFFFFFFFFFFFFFFF))
    idb = _pcapng_block(0x00000001, struct.pack("<HHI", link_type, 0, 65535))
    blocks = [shb, idb]
    for ts, raw in packets:
        ts_us = int(round(ts * 1_000_000))
        ts_hi = (ts_us >> 32) & 0xFFFFFFFF
        ts_lo = ts_us & 0xFFFFFFFF
        epb_payload = struct.pack("<IIIII", 0, ts_hi, ts_lo, len(raw), len(raw)) + raw
        blocks.append(_pcapng_block(0x00000006, epb_payload))
    path.write_bytes(b"".join(blocks))


def test_pcap_extractor_matches_live_sniffer_exactly(tmp_path):
    t0 = 1700000000.0
    frames = [
        (t0, _ipv4_tcp_frame("10.0.0.2", "10.0.0.10", 51000, 443, 0x02, win_size=65535, payload=b"")),
        (t0 + 0.010, _ipv4_tcp_frame("10.0.0.10", "10.0.0.2", 443, 51000, 0x12, win_size=29200, payload=b"")),
        (t0 + 0.025, _ipv4_tcp_frame("10.0.0.2", "10.0.0.10", 51000, 443, 0x18, win_size=65535, payload=b"GET / HTTP/1.1")),
        (t0 + 0.045, _ipv4_tcp_frame("10.0.0.10", "10.0.0.2", 443, 51000, 0x11, win_size=29200, payload=b"OK")),
        (t0 + 0.050, _ipv4_tcp_frame("10.0.0.2", "10.0.0.10", 51000, 443, 0x11, win_size=65535, payload=b"")),
    ]
    pcap_path = tmp_path / "sample.pcap"
    _write_classic_pcap(pcap_path, frames)

    X_pcap, ts_ns, flow_dicts, stats = extract_pcap_flows(pcap_path)
    assert stats.packets_total == 5
    assert stats.packets_ipv4_parsed == 5
    assert stats.flows_extracted == 1
    assert X_pcap.shape == (1, len(FEATURE_NAMES))
    assert ts_ns.tolist() == [int(t0 * 1e9)]

    # Compare against LiveFlowSniffer fed the exact same raw frames + timestamps
    live_flushed = []
    sniffer = LiveFlowSniffer(on_flow_flushed=live_flushed.append)
    for ts, raw in frames:
        pkt = sniffer.parse_ipv4_packet(raw)
        assert pkt is not None
        sniffer.process_packet(*pkt, timestamp=ts, header_len=pkt.header_len)
    X_live = extract_features_matrix(live_flushed)
    assert X_live.shape == X_pcap.shape
    np.testing.assert_allclose(X_pcap, X_live, rtol=1e-6, atol=1e-6)


def test_pcap_extractor_supports_big_endian_nano_vlan_and_pcapng(tmp_path):
    t0 = 1700001000.25
    vlan_syn = _ipv4_tcp_frame("192.168.1.5", "192.168.1.99", 40001, 22, 0x02, payload=b"", vlan_id=42)
    vlan_rst = _ipv4_tcp_frame("192.168.1.99", "192.168.1.5", 22, 40001, 0x14, payload=b"", vlan_id=42)

    pcap_nano = tmp_path / "be_nano.pcap"
    _write_classic_pcap(pcap_nano, [(t0, vlan_syn), (t0 + 0.002, vlan_rst)], endian=">", nano=True)
    X_nano, _, _, stats_nano = extract_pcap_flows(pcap_nano)
    assert stats_nano.flows_extracted == 1
    assert X_nano[0, FEATURE_NAMES.index("flow_duration")] == pytest.approx(2000.0, abs=0.25)
    assert X_nano[0, FEATURE_NAMES.index("rst_flag_count")] == 1.0

    # Linux SLL (linktype=113) inside PCAPNG
    raw_ip = _ipv4_tcp_frame("172.16.0.1", "172.16.0.2", 5555, 8080, 0x02, eth=False, payload=b"")
    sll_frame = b"\x00" * 14 + b"\x08\x00" + raw_ip
    pcapng_path = tmp_path / "sll.pcapng"
    _write_pcapng(pcapng_path, [(t0, sll_frame)], link_type=113)
    X_ng, _, _, stats_ng = extract_pcap_flows(pcapng_path)
    assert stats_ng.flows_extracted == 1
    assert X_ng[0, FEATURE_NAMES.index("syn_flag_count")] == 1.0


def test_export_pcap_to_npz_and_eval_pcap_cli(tmp_path):
    t0 = 1700002000.0
    frames = [
        (t0, _ipv4_tcp_frame("10.1.0.5", "10.1.0.1", 60000 + i, 80 + i, 0x02, payload=b""))
        for i in range(4)
    ]
    pcap_path = tmp_path / "scan.pcap"
    _write_classic_pcap(pcap_path, frames)

    npz_path = tmp_path / "scan.npz"
    sidecar_path = tmp_path / "scan.fingerprints.jsonl"
    stats = export_pcap_to_npz(pcap_path, npz_path, label="PortScan", sidecar_jsonl=sidecar_path)
    assert stats.flows_extracted == 4
    with np.load(npz_path, allow_pickle=False) as loaded:
        assert loaded["X"].shape == (4, len(FEATURE_NAMES))
        assert loaded["y"].tolist() == ["PortScan"] * 4
        assert len(loaded["row_hashes"]) == 4

    lines = [json.loads(line) for line in sidecar_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 4
    assert all(set(item) == {"feature_sha256", "label"} and item["label"] == "PortScan" for item in lines)

    trained_bundle = Path(__file__).resolve().parents[1] / "data" / "models" / "trained"
    report = evaluate_pcaps(trained_bundle, [(pcap_path, "PortScan")])
    assert report["schema_version"] == "cyberguard-pcap-evaluation-v1"
    assert report["total_flows"] == 4
    assert report["production_approved"] is False
    assert "labeled_metrics" in report
