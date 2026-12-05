"""End-to-End Real-Time Latency & Throughput Benchmark for CyberGuard CPS (v4).

Unlike inference-only matrix timings, this benchmark measures the FULL operational loop:
  1. Raw Ethernet/IPv4/S7comm packet parsing (``LiveFlowSniffer.parse_ipv4_packet``)
  2. Bidirectional flow assembly & timeout/FIN flush (``LiveFlowSniffer.process_packet``)
  3. 46-feature extraction, Normalizer transform, XGBoost+LGB Classifier, StatisticalFilter,
     HybridResAE Autoencoder & Canonical Router (``DetectionPipeline.detect_batch``)
  4. Async worker queue + SQLite persistence + live Z3 Safety Gate I_5 verification
     & HMAC-SHA256 Rollback Receipt issuance (``LiveFlowWorker`` + ``ActuatorRouter``)

Reports Mean / P50 / P95 / P99 end-to-end latencies and packet/flow throughput.
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
from pathlib import Path

import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.actuators.router import default_router
from backend.db.init_db import init_all
from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.classifier import AttackClassifier
from backend.detection.features import FEATURE_NAMES_V4
from backend.detection.integrity import validate_artifact_bundle
from backend.detection.live_plc_bridge import LivePhysicalTwinBridge
from backend.detection.live_sniffer import LiveFlowSniffer
from backend.detection.live_worker import LiveFlowWorker
from backend.detection.normalizer import Normalizer
from backend.detection.pipeline import DetectionPipeline
from backend.detection.statistical import StatisticalFilter
from backend.safety.formal_verifier import ICS_OT_PORTS


def _build_s7_ethernet_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    tcp_flags: int,
    s7_func: int,
    *,
    src_mac: bytes = b"\x00\x11\x22\x33\x44\x55",
    dst_mac: bytes = b"\xaa\xbb\xcc\xdd\xee\xff",
    win_size: int = 64240,
) -> bytes:
    """Construct a valid Ethernet+IPv4+TCP+TPKT+COTP+S7comm packet."""
    # Classic S7comm Job (0x01) with 10-byte S7 header + 2-byte param (func at payload[17])
    s7_pdu = bytes([0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, s7_func & 0xFF, 0x01])
    cotp = b"\x02\xf0\x80"
    tpkt_len = 4 + len(cotp) + len(s7_pdu)
    tpkt = struct.pack("!BBH", 3, 0, tpkt_len)
    payload = tpkt + cotp + s7_pdu

    tcp_hdr = struct.pack("!HHLLBBHHH", src_port, dst_port, 1000, 1, 5 << 4, tcp_flags, win_size, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 1, 0, 64, 6, 0, socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    eth_hdr = dst_mac + src_mac + b"\x08\x00"
    return eth_hdr + ip_hdr + tcp_hdr + payload


def _percentiles_ms(values_ms: list[float]) -> dict[str, float]:
    if not values_ms:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    arr = np.asarray(values_ms, dtype=np.float64)
    return {
        "count": int(len(arr)),
        "mean_ms": round(float(arr.mean()), 4),
        "p50_ms": round(float(np.percentile(arr, 50)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "p99_ms": round(float(np.percentile(arr, 99)), 4),
        "max_ms": round(float(arr.max()), 4),
    }


def run_benchmark(bundle_dir: Path, n_flows: int = 200) -> dict:
    """Run full End-to-End real-time benchmark on a v4 CPS bundle."""
    init_all()
    meta = validate_artifact_bundle(bundle_dir)
    norm = Normalizer(feature_names=FEATURE_NAMES_V4).load(bundle_dir / "normalizer.pkl")
    stat = StatisticalFilter().load(bundle_dir / "statistical.pkl")
    clf = AttackClassifier(confidence_threshold=meta["classifier"]["abstention_threshold"]).load(
        bundle_dir / "classifier.pkl"
    )
    clf.confidence_threshold = float(meta["classifier"]["abstention_threshold"])
    ae = AutoencoderDetector(len(FEATURE_NAMES_V4), device="cpu").load(
        bundle_dir / "autoencoder.pt", len(FEATURE_NAMES_V4)
    )
    pipe = DetectionPipeline(norm, stat, clf, ae, artifact_metadata=meta)

    bridge = LivePhysicalTwinBridge(plc_host="127.0.0.1")
    bridge.load_twin_from_bundle(bundle_dir)

    sniffer = LiveFlowSniffer(idle_timeout_sec=15.0)
    sniffer.physical_score_provider = bridge.get_scores
    flushed: list[dict] = []
    sniffer.on_flow_flushed = flushed.append

    worker = LiveFlowWorker(batch_size=1, flush_interval_sec=0.05)
    worker.set_pipeline_getter(lambda: pipe)

    # Warm up PhysicalTwinBridge & DetectionPipeline JIT/BLAS state
    now = time.time()
    for step in range(8):
        bridge.feed_telemetry_row(4.806, 1.733, 2.457, 2.5, 4.806, timestamp=now + step * 0.1)
    warm_pkt = _build_s7_ethernet_frame("192.168.10.250", "192.168.10.10", 40000, 102, 0x11, 0x04)
    wp = sniffer.parse_ipv4_packet(warm_pkt, has_ethernet=True)
    if wp is not None:
        sniffer.process_packet(
            *wp,
            timestamp=now + 0.9,
            header_len=wp.header_len,
            l4_payload_len=wp.l4_payload_len,
            src_mac=wp.src_mac,
            ot_func_code=wp.ot_func_code,
            ot_is_read=wp.ot_is_read,
            ot_is_write=wp.ot_is_write,
        )
    if flushed:
        pipe.detect_batch([flushed.pop()])

    parse_times_ms: list[float] = []
    inference_only_ms: list[float] = []
    worker_e2e_ms: list[float] = []
    z3_gate_ms: list[float] = []
    e2e_attack_ms: list[float] = []

    i5_blocks_observed = 0
    total_packets = 0
    bench_t0 = time.perf_counter()

    for idx in range(n_flows):
        is_attack = (idx % 2 == 1)
        ts = now + 2.0 + idx * 0.02
        if is_attack:
            bridge.feed_telemetry_row(
                level=6.0 - 0.05 * (idx % 10),
                flow=0.0,
                fill_valve=0.0,
                discharge_valve=8.5,
                setpoint=8.0,
                timestamp=ts,
                override_valves=True,
            )
            frames = [
                _build_s7_ethernet_frame("192.168.10.250", "192.168.10.10", 52000 + idx, 102, 0x02, 0x05),
                _build_s7_ethernet_frame("192.168.10.10", "192.168.10.250", 102, 52000 + idx, 0x12, 0x05),
                _build_s7_ethernet_frame("192.168.10.250", "192.168.10.10", 52000 + idx, 102, 0x18, 0x05),
                _build_s7_ethernet_frame("192.168.10.250", "192.168.10.10", 52000 + idx, 102, 0x11, 0x05),
                _build_s7_ethernet_frame("192.168.10.10", "192.168.10.250", 102, 52000 + idx, 0x11, 0x05),
            ]
        else:
            bridge.feed_telemetry_row(4.806, 1.733, 2.457, 2.5, 4.806, timestamp=ts)
            frames = [
                _build_s7_ethernet_frame("192.168.10.100", "192.168.10.10", 50000 + idx, 102, 0x02, 0x04),
                _build_s7_ethernet_frame("192.168.10.10", "192.168.10.100", 102, 50000 + idx, 0x12, 0x04),
                _build_s7_ethernet_frame("192.168.10.100", "192.168.10.10", 50000 + idx, 102, 0x18, 0x04),
                _build_s7_ethernet_frame("192.168.10.100", "192.168.10.10", 50000 + idx, 102, 0x11, 0x04),
                _build_s7_ethernet_frame("192.168.10.10", "192.168.10.100", 102, 50000 + idx, 0x11, 0x04),
            ]

        flow_t0 = time.perf_counter()
        flushed.clear()
        for k, raw in enumerate(frames):
            total_packets += 1
            tp0 = time.perf_counter()
            pkt = sniffer.parse_ipv4_packet(raw, has_ethernet=True)
            if pkt is not None:
                sniffer.process_packet(
                    *pkt,
                    timestamp=ts + k * 0.001,
                    header_len=pkt.header_len,
                    l4_payload_len=pkt.l4_payload_len,
                    src_mac=pkt.src_mac,
                    ot_func_code=pkt.ot_func_code,
                    ot_is_read=pkt.ot_is_read,
                    ot_is_write=pkt.ot_is_write,
                )
            parse_times_ms.append((time.perf_counter() - tp0) * 1000.0)

        if not flushed:
            continue
        flow_dict = flushed[-1]

        ti0 = time.perf_counter()
        _ = pipe.detect_batch([flow_dict])
        inference_only_ms.append((time.perf_counter() - ti0) * 1000.0)

        tw0 = time.perf_counter()
        alerts_out = worker._process_batch_with_pipeline(pipe, [flow_dict])
        worker_e2e_ms.append((time.perf_counter() - tw0) * 1000.0)

        # Direct Z3 I_5 verification latency under active OT context (rate_limit vs block_ip)
        tz0 = time.perf_counter()
        res_verify = default_router.safety_verifier.verify_and_sign(
            action="block_ip",
            target=str(flow_dict["src_ip"]),
            severity="critical",
            confidence=0.98,
            parameters={
                "port": int(flow_dict["dst_port"]),
                "is_ics_ot_port": int(flow_dict["dst_port"]) in ICS_OT_PORTS,
                "asset_role": "plc",
                "physical_residual_score": float(flow_dict["physical_residual_score"]),
                "actuation_safety_conflict": float(flow_dict["actuation_safety_conflict"]),
            },
        )
        z3_gate_ms.append((time.perf_counter() - tz0) * 1000.0)
        if is_attack and not res_verify.admitted:
            i5_blocks_observed += 1

        total_flow_ms = (time.perf_counter() - flow_t0) * 1000.0
        if alerts_out or is_attack:
            e2e_attack_ms.append(total_flow_ms)

    elapsed_sec = max(1e-6, time.perf_counter() - bench_t0)
    return {
        "schema_version": "cyberguard-realtime-e2e-benchmark-v1",
        "bundle": str(bundle_dir),
        "flows_evaluated": n_flows,
        "packets_processed": total_packets,
        "elapsed_seconds": round(elapsed_sec, 3),
        "throughput_flows_per_sec": round(n_flows / elapsed_sec, 2),
        "throughput_packets_per_sec": round(total_packets / elapsed_sec, 2),
        "i5_physical_blocks_on_attack": i5_blocks_observed,
        "stages": {
            "packet_parse_and_flow_update_per_pkt": _percentiles_ms(parse_times_ms),
            "pipeline_inference_only_per_flow": _percentiles_ms(inference_only_ms),
            "worker_detect_plus_sqlite_plus_containment_per_flow": _percentiles_ms(worker_e2e_ms),
            "z3_formal_gate_i5_per_decision": _percentiles_ms(z3_gate_ms),
            "full_end_to_end_per_flow_total": _percentiles_ms(e2e_attack_ms),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark true end-to-end real-time CPS pipeline latency")
    parser.add_argument(
        "--bundle",
        type=Path,
        default=BASE_DIR / "data" / "models" / "candidates" / "candidate-ics-level-control-v4-v2",
    )
    parser.add_argument("--flows", type=int, default=200)
    args = parser.parse_args()
    report = run_benchmark(args.bundle, n_flows=args.flows)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
