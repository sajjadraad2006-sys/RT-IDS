"""Tests for streaming PCAP/PCAPNG 32-feature extraction and offline PCAP evaluation."""
from __future__ import annotations

import json
import socket
import struct
from pathlib import Path

import numpy as np
import pytest

from backend.detection.features import FEATURE_NAMES, FEATURE_NAMES_V4, extract_features_matrix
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


def test_benchmark_label_adapters_ait_and_ctu13(tmp_path):
    from backend.detection.benchmark_labels import (
        Ctu13BinetflowIndex,
        label_ait_russellmitchell_flow,
    )

    # AIT-LDSv2 dnsteal exfil, foothold scan, webattack, escalate reverse shell, and benign background
    assert label_ait_russellmitchell_flow(
        {"src_ip": "192.168.231.254", "dst_ip": "192.168.230.122", "src_port": 51000, "dst_port": 53},
        1642683000.0,
    ) == "Infiltration"
    assert label_ait_russellmitchell_flow(
        {"src_ip": "10.9.0.10", "dst_ip": "10.143.2.4", "src_port": 41234, "dst_port": 80},
        1642994000.0,
    ) == "PortScan"
    assert label_ait_russellmitchell_flow(
        {"src_ip": "10.9.0.10", "dst_ip": "10.143.2.4", "src_port": 41235, "dst_port": 443},
        1642996700.0,
    ) == "WebAttack"
    assert label_ait_russellmitchell_flow(
        {"src_ip": "192.168.230.4", "dst_ip": "192.168.230.122", "src_port": 43480, "dst_port": 47124},
        1642999025.0,
    ) == "Infiltration"
    assert label_ait_russellmitchell_flow(
        {"src_ip": "10.143.2.91", "dst_ip": "172.19.130.68", "src_port": 52000, "dst_port": 443},
        1642685000.0,
    ) == "Benign"

    # CTU-13 .binetflow index
    bf = tmp_path / "sample.binetflow"
    bf.write_text(
        "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
        "2011/08/15 10:00:00.0,1.0,tcp,147.32.84.165,1025,->,147.32.80.9,80,FSPA,0,0,10,1000,500,flow=From-Botnet-V45-TCP-HTTP\n"
        "2011/08/15 10:00:01.0,0.5,udp,147.32.84.170,50000,<->,8.8.8.8,53,CON,0,0,2,180,90,flow=Background-UDP\n",
        encoding="utf-8",
    )
    idx = Ctu13BinetflowIndex(bf)
    assert idx.label_flow({"src_ip": "147.32.84.165", "dst_ip": "147.32.80.9", "src_port": 1025, "dst_port": 80, "proto": 6}) == "Bot"
    assert idx.label_flow({"src_ip": "147.32.84.170", "dst_ip": "8.8.8.8", "src_port": 50000, "dst_port": 53, "proto": 17}) == "Benign"


def _arp_frame(sender_mac: bytes, sender_ip: str, target_ip: str, op: int = 2) -> bytes:
    eth_hdr = b"\xff\xff\xff\xff\xff\xff" + sender_mac + b"\x08\x06"
    arp_body = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, op)
        + sender_mac
        + socket.inet_aton(sender_ip)
        + b"\x00\x00\x00\x00\x00\x00"
        + socket.inet_aton(target_ip)
    )
    return eth_hdr + arp_body


def test_v4_pcap_extractor_matches_live_sniffer_and_detects_ot_arp(tmp_path):
    """Prove exact 46-feature parity between pcap_extractor and LiveFlowSniffer, plus Modbus/ARP signals."""
    t0 = 1700003000.0
    # Modbus/TCP read coils (FC 0x01) then write single coil (FC 0x05) on port 502
    mb_read = struct.pack("!HHHBBHH", 1, 0, 6, 1, 0x01, 0, 8)
    mb_write = struct.pack("!HHHBBHH", 2, 0, 6, 1, 0x05, 0, 0xFF00)

    frames = [
        (t0, _ipv4_tcp_frame("10.10.0.5", "10.10.0.20", 45000, 502, 0x02, payload=b"")),
        (t0 + 0.01, _ipv4_tcp_frame("10.10.0.20", "10.10.0.5", 502, 45000, 0x12, payload=b"")),
        (t0 + 0.02, _ipv4_tcp_frame("10.10.0.5", "10.10.0.20", 45000, 502, 0x18, payload=mb_read)),
        (t0 + 0.03, _ipv4_tcp_frame("10.10.0.5", "10.10.0.20", 45000, 502, 0x18, payload=mb_write)),
        (t0 + 0.04, _ipv4_tcp_frame("10.10.0.5", "10.10.0.20", 45000, 502, 0x11, payload=b"")),
    ]
    pcap_path = tmp_path / "modbus_v4.pcap"
    _write_classic_pcap(pcap_path, frames)

    X_pcap, _, _, stats = extract_pcap_flows(pcap_path, schema_version="v4")
    assert stats.flows_extracted == 1
    assert X_pcap.shape == (1, len(FEATURE_NAMES_V4))

    live_flushed = []
    sniffer = LiveFlowSniffer(on_flow_flushed=live_flushed.append)
    for ts, raw in frames:
        pkt = sniffer.parse_ipv4_packet(raw, has_ethernet=True)
        assert pkt is not None
        sniffer.process_packet(
            *pkt,
            timestamp=ts,
            header_len=pkt.header_len,
            l4_payload_len=pkt.l4_payload_len,
            src_mac=pkt.src_mac,
            ot_func_code=pkt.ot_func_code,
            ot_is_read=pkt.ot_is_read,
            ot_is_write=pkt.ot_is_write,
        )
    sniffer.flush_expired_flows(now=t0 + 20.0)
    X_live = extract_features_matrix(live_flushed, feature_names=FEATURE_NAMES_V4)
    np.testing.assert_allclose(X_pcap, X_live, rtol=1e-6, atol=1e-6)

    assert X_pcap[0, FEATURE_NAMES_V4.index("is_ics_ot_port")] == 1.0
    assert X_pcap[0, FEATURE_NAMES_V4.index("dst_port_category")] == 2.0
    assert X_pcap[0, FEATURE_NAMES_V4.index("ics_write_vs_read_ratio")] == pytest.approx(0.5, abs=1e-6)
    assert X_pcap[0, FEATURE_NAMES_V4.index("ics_func_code_novelty")] == 1.0
    assert X_pcap[0, FEATURE_NAMES_V4.index("zero_payload_pkt_ratio")] == pytest.approx(3.0 / 5.0, abs=1e-6)

    # ARP spoofing: two distinct MACs claim 10.10.0.1 within 60s
    arp_pcap = tmp_path / "arp_spoof.pcap"
    _write_classic_pcap(
        arp_pcap,
        [
            (t0, _arp_frame(b"\xaa\x00\x00\x00\x00\x01", "10.10.0.1", "10.10.0.20")),
            (t0 + 1.0, _arp_frame(b"\xbb\x00\x00\x00\x00\x02", "10.10.0.1", "10.10.0.20")),
        ],
    )
    X_arp, _, _, st_arp = extract_pcap_flows(arp_pcap, schema_version="v4")
    assert st_arp.flows_extracted == 1
    assert X_arp[0, FEATURE_NAMES_V4.index("transport_proto_code")] == 4.0
    assert X_arp[0, FEATURE_NAMES_V4.index("l2_mac_ip_changes_win")] >= 1.0


def test_v4_bundle_end_to_end_eval_and_site_local_recalibration(tmp_path):
    """Verify full v4 46-feature bundle manifest validation, eval_pcap, and site-local recalibration."""
    from backend.detection.autoencoder import AutoencoderDetector
    from backend.detection.classifier import AttackClassifier
    from backend.detection.features import FEATURE_SCHEMA_V4
    from backend.detection.integrity import (
        COVERAGE_CONTRACT_VERSION,
        PIPELINE_V2_VERSION,
        ROUTING_V2_SCHEMA_VERSION,
        validate_artifact_bundle,
        write_artifact_manifest,
    )
    from backend.detection.normalizer import Normalizer
    from backend.detection.statistical import StatisticalFilter
    from scripts.recalibrate_autoencoder import recalibrate_site_local_bundle

    t0 = 1700004000.0
    frames = [
        (t0 + i * 0.1, _ipv4_tcp_frame("10.2.0.2", "10.2.0.10", 40000 + i, 502, 0x02, payload=b""))
        for i in range(25)
    ]
    pcap_path = tmp_path / "site_benign.pcap"
    _write_classic_pcap(pcap_path, frames)

    rng = np.random.default_rng(31)
    n_v4 = len(FEATURE_NAMES_V4)
    X_tr = np.vstack([rng.normal(0, 0.5, size=(120, n_v4)), rng.normal(4.0, 0.5, size=(40, n_v4))])
    y_tr = np.array(["Benign"] * 120 + ["DDoS"] * 40)

    bundle_dir = tmp_path / "v4_bundle"
    bundle_dir.mkdir()
    norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4).fit(X_tr[:120])
    Xn = norm.transform(X_tr)
    stat = StatisticalFilter(threshold=5.0).fit(Xn[:120])
    clf = AttackClassifier(confidence_threshold=0.6).fit(Xn, y_tr, n_estimators=15, max_depth=3)
    ae = AutoencoderDetector(
        n_v4, quantile=99.0, hidden_dims=(64, 32, 8), architecture="hybrid_res_ae", n_latent_clusters=4
    ).fit(Xn[:100], Xn[100:120], epochs=3, batch=32)

    norm.save(bundle_dir / "normalizer.pkl")
    stat.save(bundle_dir / "statistical.pkl")
    clf.save(bundle_dir / "classifier.pkl")
    ae.save(bundle_dir / "autoencoder.pt")

    write_artifact_manifest(
        bundle_dir,
        dataset_entries=[{"id": "synth_v4", "sha256": "0" * 64}],
        metrics={"test": True},
        classes=list(clf.classes_),
        abstention_threshold=clf.confidence_threshold,
        code_revision="test",
        production_approved=False,
        autoencoder_metadata={"threshold": float(ae.threshold)},
        coverage_contract={
            "schema_version": COVERAGE_CONTRACT_VERSION,
            "trained_supported_labels": sorted(clf.classes_),
            "evaluated_labels": sorted(clf.classes_),
            "ood_only_labels": [],
            "unsupported_labels": [],
            "telemetry_profile": "unified-cps-46features-v4",
        },
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        routing_calibration={
            "known_attack_confidence_threshold": float(clf.confidence_threshold),
            "statistical_anomaly_threshold": float(stat.threshold),
            "autoencoder_error_threshold": float(ae.threshold),
            "calibration_source": "unit_test",
            "calibration_dataset_hashes": {"synth_v4": "0" * 64},
        },
        evaluation_only=True,
        feature_schema_version=FEATURE_SCHEMA_V4,
    )
    validate_artifact_bundle(bundle_dir)

    report = evaluate_pcaps(bundle_dir, [(pcap_path, "Benign")])
    assert report["total_flows"] == 25

    out_bundle = tmp_path / "v4_sitelocal"
    summary = recalibrate_site_local_bundle(
        bundle_dir, [pcap_path], output_bundle=out_bundle, quantile=99.0, n_clusters=2, train_fraction=1.0
    )
    assert summary["samples"] == 25
    validate_artifact_bundle(out_bundle)


def test_s7comm_ack_data_and_align_flows_with_telemetry(tmp_path):
    """Verify S7comm Job/Ack_Data FC parsing and synchronized physical-twin fusion."""
    from backend.detection.live_sniffer import parse_ot_payload
    from backend.detection.pcap_extractor import align_flows_with_telemetry
    from backend.safety.physical_twin import PhysicalTwinMonitor

    # S7comm Job Read (0x04) vs Ack_Data Write (0x05 at offset 19)
    s7_job_read = bytes.fromhex("0300001f02f080320100000002000e00000401120a10020036000184000000")
    s7_ack_write = bytes.fromhex("0300001602f0803203000000030002000100000501ff")
    assert parse_ot_payload(56513, 102, s7_job_read) == (0x04, True, False)
    assert parse_ot_payload(102, 56513, s7_ack_write) == (0x05, False, True)

    t0 = 1796303500.0
    frames = [
        (t0 + 0.1, _ipv4_tcp_frame("192.168.10.100", "192.168.10.1", 56513, 102, 0x18, payload=s7_job_read)),
        (t0 + 0.2, _ipv4_tcp_frame("192.168.10.1", "192.168.10.100", 102, 56513, 0x18, payload=s7_ack_write)),
        (t0 + 0.3, _ipv4_tcp_frame("192.168.10.100", "192.168.10.1", 56513, 102, 0x14, payload=b"")),
        (t0 + 2.5, _ipv4_tcp_frame("192.168.10.100", "192.168.10.1", 56514, 102, 0x18, payload=s7_job_read)),
        (t0 + 2.6, _ipv4_tcp_frame("192.168.10.1", "192.168.10.100", 102, 56514, 0x18, payload=s7_ack_write)),
    ]
    pcap_path = tmp_path / "s7_sync.pcap"
    _write_classic_pcap(pcap_path, frames)
    X, _ts_ns, dicts, _ = extract_pcap_flows(
        pcap_path, idle_timeout_sec=1.0, active_timeout_sec=0.95, schema_version="v4"
    )
    assert len(X) == 2
    assert X[0, FEATURE_NAMES_V4.index("ics_write_vs_read_ratio")] == pytest.approx(0.5, abs=1e-6)

    # Synchronized physical telemetry: t0..t0+1.0 normal, t0+2.0..t0+3.0 anomaly
    rng = np.random.default_rng(7)
    benign_mat = np.column_stack([
        5.0 + rng.normal(0, 0.05, 40),
        1.8 + rng.normal(0, 0.02, 40),
        2.5 + rng.normal(0, 0.05, 40),
        np.full(40, 2.5),
        np.full(40, 5.0),
    ])
    twin = PhysicalTwinMonitor().fit(benign_mat, feature_names=["Level", "Flow", "Fill_Valve", "Discharge_Valve", "Setpoint"])

    tel_ts = np.array([t0 + i * 0.2 for i in range(16)])
    tel_vals = benign_mat[:16].copy()
    tel_lbls = ["Benign"] * 16
    for i in range(10, 16):
        tel_vals[i, 2] = 10.0
        tel_vals[i, 3] = 0.0
        tel_vals[i, 0] = 9.0
        tel_lbls[i] = "Actuator_Tampering"

    X_fused, flow_lbls = align_flows_with_telemetry(X, dicts, tel_ts, tel_vals, twin, telemetry_labels=tel_lbls)
    assert flow_lbls == ["Benign", "Actuator_Tampering"]
    idx_res = FEATURE_NAMES_V4.index("physical_residual_score")
    idx_conf = FEATURE_NAMES_V4.index("actuation_safety_conflict")
    assert X_fused[1, idx_res] > X_fused[0, idx_res]
    assert X_fused[1, idx_conf] >= 0.5




