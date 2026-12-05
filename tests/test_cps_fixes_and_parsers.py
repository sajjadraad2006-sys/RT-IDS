"""Regression tests for Track 3 CPS fixes: OT parsers, v4 stat bounds, EWMA twin drift, and live Z3 I_5."""
from __future__ import annotations

import json
import struct
from types import SimpleNamespace

import numpy as np

from backend.decision.engine import build_smart_log, extract_cps_verifier_parameters
from backend.detection.features import FEATURE_NAMES_V4
from backend.detection.live_sniffer import LiveFlowSniffer, parse_ot_payload
from backend.detection.live_worker import LiveFlowWorker
from backend.detection.pipeline import Alert
from backend.detection.statistical import StatisticalFilter
from backend.safety.physical_twin import PhysicalTwinMonitor


def test_parse_ot_payload_s7plus_opcua_enip():
    # S7comm-Plus (0x72) SetMultiVariables write (0x0542) and GetMultiVariables read (0x054c)
    s7p_write = b"\x03\x00\x00\x20\x02\xf0\x80\x72\x02\x00\x11\x31\x00\x00\x05\x42\x00\x00"
    fc_w, r_w, w_w = parse_ot_payload(50467, 102, s7p_write)
    assert fc_w == 0x0542
    assert r_w is False and w_w is True

    s7p_read = b"\x03\x00\x00\x20\x02\xf0\x80\x72\x02\x00\x11\x31\x00\x00\x05\x4c\x00\x00"
    fc_r, r_r, w_r = parse_ot_payload(50467, 102, s7p_read)
    assert fc_r == 0x054C
    assert r_r is True and w_r is False

    # Classic S7 Userdata (0x07) reads subfunction byte at index 21
    s7_ud = bytes([0x03, 0x00, 0x00, 0x1A, 0x02, 0xF0, 0x80, 0x32, 0x07] + [0] * 12 + [0x04, 0x00])
    fc_u, _, _ = parse_ot_payload(40000, 102, s7_ud)
    assert fc_u == 0x04

    # OPC UA (4840) HEL / MSG header
    opc_hel = b"HELF\x20\x00\x00\x00"
    fc_opc, _, _ = parse_ot_payload(51000, 4840, opc_hel)
    assert fc_opc == int.from_bytes(b"HEL", "big")

    # EtherNet/IP (44818) SendRRData (0x006F LE)
    enip = struct.pack("<HHII8sI", 0x006F, 8, 1, 0, b"\x00" * 8, 0)
    fc_enip, _, _ = parse_ot_payload(51001, 44818, enip)
    assert fc_enip == 0x006F


def test_statistical_filter_clamps_v4_discrete_and_cold_start_indices():
    rng = np.random.default_rng(7)
    X_ben = rng.normal(0.0, 0.2, size=(120, len(FEATURE_NAMES_V4)))
    for col in (32, 33, 40, 43):
        X_ben[:, col] = 0.0
    stat = StatisticalFilter(threshold=3.5).fit(X_ben)

    probe = np.zeros((1, len(FEATURE_NAMES_V4)), dtype=np.float64)
    probe[0, 32] = 4.0   # transport_proto_code (e.g. ARP)
    probe[0, 33] = 2.0   # dst_port_category (ICS/OT)
    probe[0, 40] = 1.0   # is_ics_ot_port
    probe[0, 43] = 1.0   # ics_func_code_novelty cold-start
    assert stat.max_z_scores(probe)[0] <= 2.0


def test_live_worker_wires_i5_cps_gate_on_plc_transient(monkeypatch):
    from backend.actuators.router import default_router

    captured: list[dict] = []
    orig_exec = default_router.execute_action

    def _spy_exec(action, target, params=None, mode="simulation", proof_receipt=None):
        captured.append({"action": action, "target": target, "params": dict(params or {}), "mode": mode})
        return orig_exec(action, target, params=params, mode=mode, proof_receipt=proof_receipt)

    monkeypatch.setattr(default_router, "execute_action", _spy_exec)

    class _DummyPipe:
        def detect_batch(self, rows):
            return [
                Alert(
                    severity="critical",
                    type="Setpoint_Manipulation",
                    confidence=0.98,
                    anomaly_score=5.2,
                    stage="classifier",
                    route="known_attack",
                    evidence={"production_approved": False},
                )
                for _ in rows
            ]

    worker = LiveFlowWorker(batch_size=1)
    flow = {name: 0.0 for name in FEATURE_NAMES_V4}
    flow.update({
        "src_ip": "192.168.10.250",
        "dst_ip": "192.168.10.10",
        "src_port": 54321.0,
        "dst_port": 102.0,
        "Destination Port": 102.0,
        "is_ics_ot_port": 1.0,
        "physical_residual_score": 4.4,
        "actuation_safety_conflict": 0.75,
        "session_id": "i5-live-test",
    })
    out = worker._process_batch_with_pipeline(_DummyPipe(), [flow])
    assert len(out) == 1
    assert len(captured) == 1
    assert captured[0]["params"]["port"] == 102
    assert captured[0]["params"]["is_ics_ot_port"] is True
    assert captured[0]["params"]["physical_residual_score"] == 4.4
    assert captured[0]["params"]["actuation_safety_conflict"] == 0.75
    # Without Two-Person approval + safe fallback, I_5 must block severing block_ip
    assert out[0]["executed_action"] == "blocked_by_policy:block_ip"


def test_build_smart_log_propagates_flow_json_cps_context():
    rec = SimpleNamespace(
        id=9901,
        created_at=1700000000.0,
        severity="critical",
        type="Actuator_Tampering",
        confidence=0.96,
        anomaly_score=4.8,
        stage="classifier",
        route="known_attack",
        mitre_techniques='["T0855"]',
        top_features='[["packets_per_sec", 2.1]]',
        source_file="live://sniffer",
        flow_json=json.dumps({
            "src_ip": "192.168.10.250",
            "dst_ip": "192.168.10.10",
            "dst_port": 502,
            "is_ics_ot_port": True,
            "physical_residual_score": 4.9,
            "actuation_safety_conflict": 0.88,
        }),
    )
    smart = build_smart_log(rec)
    assert smart.source["kind"] == "live_stream"
    cps = extract_cps_verifier_parameters(smart)
    assert cps["port"] == 502
    assert cps["is_ics_ot_port"] is True
    assert cps["physical_residual_score"] == 4.9
    assert cps["actuation_safety_conflict"] == 0.88


def test_physical_twin_slow_drift_pers_ewma():
    rng = np.random.default_rng(123)
    t = np.linspace(0, 60, 400)
    x0 = 50.0 + 5.0 * np.sin(t)
    x1 = 2.0 * x0 + rng.normal(0, 0.2, size=len(t))
    x2 = 0.5 * x0 + rng.normal(0, 0.1, size=len(t))
    X_ben = np.column_stack([x0, x1, x2])
    twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=0.10).fit(
        X_ben, feature_names=["CH0", "CH1", "CH2"]
    )
    res_ben, _ = twin.score_sequence(X_ben)
    assert float(np.percentile(res_ben, 99.0)) <= 2.35

    # Inject a subtle sustained offset (+1.35 on CH1 across 80 ticks)
    X_slow = X_ben[:120].copy()
    X_slow[40:, 1] += 1.35
    res_slow, _ = twin.score_sequence(X_slow)
    assert float(res_slow[50:].max()) > float(res_ben.max())
