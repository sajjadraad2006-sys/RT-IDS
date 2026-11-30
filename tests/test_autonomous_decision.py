"""Tests for autonomous decision engine with active defense actuation."""
import json
import pytest

from backend.decision.engine import parse_and_guard_ai_decision, decision_messages
from backend.decision.models import (
    SmartLog,
    DetectionEvidence,
    Verdict,
    RecommendedAction,
)


def _make_dummy_smart_log(threat="DDoS", src_ip="203.0.113.60"):
    return SmartLog(
        event_id="test-event-01",
        alert_id=101,
        created_at=1700000000.0,
        source={"kind": "flow", "src_ip": src_ip, "remote_ip": src_ip},
        detection=DetectionEvidence(
            type=threat,
            severity="critical",
            stage="classifier",
            confidence=0.96,
            anomaly_score=4.2,
            mitre_techniques=["T1498"],
        ),
        operational_mode="evaluation_only",
        review_required=True,
        review_reason="classifier_alert",
        evidence_fingerprint="abc123fingerprint",
    )


def test_parse_and_guard_autonomous_actuation_simulation():
    smart_log = _make_dummy_smart_log()
    llm_payload = json.dumps({
        "verdict": "malicious",
        "confidence": 0.95,
        "recommended_action": "block_ip",
        "rationale": "High-confidence volumetric DDoS observed from source IP.",
        "evidence": ["flow_packets_s=90000"],
        "containment": ["Block remote source IP"],
        "limitations": [],
    })

    decision = parse_and_guard_ai_decision(
        llm_payload,
        smart_log,
        provider="test-provider",
        autonomous_actuate=True,
        execution_mode="simulation",
    )

    assert decision.verdict == Verdict.malicious
    assert decision.confidence == 0.95
    assert decision.recommended_action == RecommendedAction.block_ip
    assert decision.executed_action == "simulated:block_ip"
    assert decision.execution_mode == "simulation"
    assert decision.actuator_result is not None
    assert decision.actuator_result["simulated"] is True
    assert decision.rollback_token is not None
    assert decision.requires_human is False


def test_parse_and_guard_rejects_loopback_autonomous_attack():
    # If LLM attempts to block localhost (prompt injection or hallucination)
    smart_log = _make_dummy_smart_log(src_ip="127.0.0.1")
    llm_payload = json.dumps({
        "verdict": "malicious",
        "confidence": 0.99,
        "recommended_action": "block_ip",
        "rationale": "Attempt to block loopback",
        "evidence": [],
        "containment": [],
        "limitations": [],
    })

    decision = parse_and_guard_ai_decision(
        llm_payload,
        smart_log,
        provider="test-provider",
        autonomous_actuate=True,
        execution_mode="simulation",
        target="127.0.0.1",
    )

    # Must be intercepted by guardrail
    assert decision.requires_human is True
    assert decision.executed_action == "none"
    assert any("guardrail" in lim.lower() for lim in decision.limitations)


def test_decision_messages_includes_defense_grounding():
    smart_log = _make_dummy_smart_log()
    defense_ctx = "GROUNDED D3FEND: D3-NIPF Network Ingress Packet Filtering"
    msgs = decision_messages(smart_log, mitre_context="T1498 details", defense_context=defense_ctx)

    assert len(msgs) == 2
    assert "D3-NIPF" in msgs[1]["content"]
    assert "autonomous defense decision engine" in msgs[0]["content"]


def test_parse_and_guard_two_person_rule_blocks_unauthorized_enforcement():
    smart_log = _make_dummy_smart_log(src_ip="203.0.113.60")
    llm_payload = json.dumps({
        "verdict": "malicious",
        "confidence": 0.95,
        "recommended_action": "block_ip",
        "rationale": "High confidence attack",
        "evidence": [],
        "containment": [],
        "limitations": [],
    })

    # Enforcement mode without dual credentials must be blocked
    decision = parse_and_guard_ai_decision(
        llm_payload,
        smart_log,
        provider="test-provider",
        autonomous_actuate=True,
        execution_mode="enforcement",
    )

    assert decision.requires_human is True
    assert decision.executed_action == "none"
    assert any("two-person rule" in lim.lower() for lim in decision.limitations)
    assert decision.actuator_result is None


def test_parse_and_guard_rejects_empty_target_safely():
    # Test path when neither target nor smart_log.source has any target IP
    smart_log = _make_dummy_smart_log()
    smart_log.source.clear()
    llm_payload = json.dumps({
        "verdict": "malicious",
        "confidence": 0.95,
        "recommended_action": "block_ip",
        "rationale": "High confidence attack with missing telemetry IP",
        "evidence": [],
        "containment": [],
        "limitations": [],
    })

    decision = parse_and_guard_ai_decision(
        llm_payload,
        smart_log,
        provider="test-provider",
        autonomous_actuate=True,
        execution_mode="simulation",
        target="",
    )

    assert decision.requires_human is True
    assert decision.executed_action == "none"
    assert any("no target ip" in lim.lower() for lim in decision.limitations)


def test_build_smart_log_preserves_v4_cps_features_and_enforces_i5():
    from types import SimpleNamespace
    from backend.decision.engine import build_smart_log, extract_cps_verifier_parameters

    record = SimpleNamespace(
        id=901,
        created_at=1700001000.0,
        severity="critical",
        type="DoS",
        confidence=0.97,
        anomaly_score=6.8,
        stage="classifier",
        route="known_attack",
        mitre_techniques='["T0855"]',
        top_features='[["zero_payload_pkt_ratio", 5.2], ["physical_residual_score", 4.6], ["is_ics_ot_port", 1.0]]',
        evidence_json=json.dumps({
            "feature_evidence": [
                {"name": "zero_payload_pkt_ratio", "observed_value": 0.91, "normalized_value": 2.4, "z_score": 5.2},
                {"name": "is_ics_ot_port", "observed_value": 1.0, "normalized_value": 1.0, "z_score": 4.9},
                {"name": "physical_residual_score", "observed_value": 4.6, "normalized_value": 4.6, "z_score": 4.6},
                {"name": "actuation_safety_conflict", "observed_value": 0.85, "normalized_value": 0.85, "z_score": 4.1},
            ]
        }),
        input_schema_json='{"feature_coverage_percentage": 100.0, "detected_input_profile": "unified-cps-46features-v4"}',
    )
    smart_log = build_smart_log(record)
    kept_names = {fe.name for fe in smart_log.detection.feature_evidence}
    assert {"zero_payload_pkt_ratio", "is_ics_ot_port", "physical_residual_score", "actuation_safety_conflict"}.issubset(kept_names)
    assert ("zero_payload_pkt_ratio", 5.2) in smart_log.detection.top_features

    # Attach PLC target & port in source and verify I_5 blocks unsafe severing without dual fallback
    smart_log.source.update({"src_ip": "10.20.30.40", "port": "502", "asset_role": "plc"})
    cps_params = extract_cps_verifier_parameters(smart_log)
    assert cps_params["is_ics_ot_port"] is True
    assert cps_params["physical_residual_score"] == 4.6
    assert cps_params["actuation_safety_conflict"] == 0.85

    llm_payload = json.dumps({
        "verdict": "malicious",
        "confidence": 0.98,
        "recommended_action": "isolate_port",
        "rationale": "Modbus write flood detected alongside physical residual spike.",
        "evidence": ["physical_residual_score=4.6"],
        "containment": ["Isolate Modbus port 502"],
        "limitations": [],
    })
    blocked = parse_and_guard_ai_decision(
        llm_payload,
        smart_log,
        provider="test-provider",
        autonomous_actuate=True,
        execution_mode="simulation",
        target="502",
    )
    assert blocked.executed_action == "none"
    assert blocked.requires_human is True
    assert any("i5_physical_safety_envelope" in lim.lower() for lim in blocked.limitations)

    # Now authorize with verified safe fallback and distinct Two-Person identities
    smart_log.source["initiator_id"] = "analyst_1"
    smart_log.source["approver_id"] = "supervisor_2"
    smart_log.source["safe_fallback_verified"] = "true"
    admitted = parse_and_guard_ai_decision(
        llm_payload,
        smart_log,
        provider="test-provider",
        autonomous_actuate=True,
        execution_mode="simulation",
        target="502",
    )
    assert admitted.executed_action == "simulated:isolate_port"
    assert admitted.rollback_token is not None
    assert admitted.requires_human is False


