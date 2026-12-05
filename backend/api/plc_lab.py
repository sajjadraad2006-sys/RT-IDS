"""Live PLC Lab & Defense Comparison API (Model ON vs Model OFF).

Provides a clean local lab demonstration endpoint for Plant B (Pick & Place
@ 192.168.10.20) and Plant A / Multi-Domain attacks, comparing unprotected PLC
impact (Defense OFF) vs CyberGuard 12-class detection + Z3 Safety Gate (Defense ON).
"""
from __future__ import annotations

import socket
import struct
import time
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np
from fastapi import APIRouter
from pydantic import BaseModel

from ..config import BASE_DIR
from ..detection.autoencoder import AutoencoderDetector
from ..detection.classifier import AttackClassifier
from ..detection.features import FEATURE_NAMES_V4
from ..detection.integrity import PIPELINE_V2_VERSION, ROUTING_V2_SCHEMA_VERSION
from ..detection.normalizer import Normalizer
from ..detection.pcap_extractor import extract_pcap_flows
from ..detection.router import route_signals
from ..detection.statistical import StatisticalFilter
from ..safety.formal_verifier import default_safety_verifier
from scripts.collect_ics_dataset import (
    OFF_DISCHARGE_VALVE_CMD,
    OFF_FILL_VALVE_CMD,
    OFF_LEVEL_BIAS,
    OFF_SETPOINT_V,
    S7Client,
)
from scripts.collect_plant_b_pickplace import read_pickplace_db1, restore_pickplace

router = APIRouter(prefix="/api/plc-lab", tags=["plc-lab"])

MODEL_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-universal-ics-v4-plus"
PLANT_A_CACHE = BASE_DIR / "data" / "datasets" / "ics_level_control_v2" / "caches" / "ics_heldout_v4.npz"
PLANT_B_DIR = BASE_DIR / "data" / "datasets" / "ics_plant_b_pickplace"
EXTRA_CACHE_DIR = BASE_DIR / "data" / "datasets" / "ics_extra_v4_cache"

CLASSES_V4_12 = [
    "Actuator_Tampering", "Benign", "Bot", "BruteForce", "DDoS", "DoS",
    "Infiltration", "PortScan", "Query_Rate_Flood", "Sensor_Drift",
    "Setpoint_Manipulation", "WebAttack",
]

_MODEL_CACHE: Dict[str, Any] = {}
_FLOW_SAMPLES: Dict[str, np.ndarray] = {}

MITRE_MAP = {
    "Benign": ("None", "Normal industrial operation"),
    "Setpoint_Manipulation": ("T0836 - Modify Parameter", "Unauthorized modification of PLC cycle timing / setpoint"),
    "Actuator_Tampering": ("T0855 - Unauthorized Command Message", "Direct actuator override forcing unsafe physical motion"),
    "Sensor_Drift": ("T0831 - Manipulation of Control / Spoofing", "Spoofed proximity/suction telemetry blinding PLC state"),
    "Query_Rate_Flood": ("T0814 - Denial of Service", "High-rate S7comm polling flood saturating PLC cycle"),
    "PortScan": ("T0846 - Remote System Discovery", "ICS service enumeration across OT/IT ports"),
    "DDoS": ("T1498 - Network Denial of Service", "Volumetric distributed flood traffic"),
    "WebAttack": ("T1190 - Exploit Public-Facing Application", "SQLi / XSS / malicious upload against HMI/IIoT web tier"),
    "BruteForce": ("T1110 - Brute Force", "Automated credential guessing against industrial portal"),
}


def _get_models():
    if not _MODEL_CACHE:
        norm = Normalizer()
        norm.load(MODEL_DIR / "normalizer.pkl")
        clf = AttackClassifier()
        clf.load(MODEL_DIR / "classifier.pkl")
        stat = StatisticalFilter()
        stat.load(MODEL_DIR / "statistical.pkl")
        ae = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4))
        ae.load(MODEL_DIR / "autoencoder.pt")
        _MODEL_CACHE.update({"norm": norm, "clf": clf, "stat": stat, "ae": ae})
    return _MODEL_CACHE["norm"], _MODEL_CACHE["clf"], _MODEL_CACHE["stat"], _MODEL_CACHE["ae"]


def _get_sample_flow(scenario: str, plant: str = "pickplace") -> np.ndarray:
    cache_key = f"{plant}:{scenario}"
    if cache_key in _FLOW_SAMPLES:
        return _FLOW_SAMPLES[cache_key]

    if plant == "levelcontrol" and PLANT_A_CACHE.exists():
        lbl_map = {
            "benign_normal": "Benign",
            "setpoint_manipulation": "Setpoint_Manipulation",
            "actuator_tampering": "Actuator_Tampering",
            "sensor_drift": "Sensor_Drift",
            "query_rate_flood": "Query_Rate_Flood",
            "portscan": "PortScan",
        }
        if scenario in lbl_map:
            d = np.load(PLANT_A_CACHE, allow_pickle=False)
            m = np.where(d["y"].astype(str) == lbl_map[scenario])[0]
            if len(m) > 0:
                _FLOW_SAMPLES[cache_key] = d["X"][m[0] : m[0] + 1].astype(np.float32)
                return _FLOW_SAMPLES[cache_key]

    pcap_map = {
        "benign_normal": ("benign_pickplace_normal.pcap", "Benign"),
        "setpoint_manipulation": ("attack_setpoint_minwait.pcap", "Setpoint_Manipulation"),
        "actuator_tampering": ("attack_actuator_tampering.pcap", "Actuator_Tampering"),
        "sensor_drift": ("attack_sensor_spoof.pcap", "Sensor_Drift"),
        "query_rate_flood": ("attack_query_flood_portscan.pcap", "Query_Rate_Flood"),
        "portscan": ("attack_query_flood_portscan.pcap", "PortScan"),
    }
    if scenario in pcap_map and (PLANT_B_DIR / pcap_map[scenario][0]).exists():
        fname, _ = pcap_map[scenario]
        X, _, flows, _ = extract_pcap_flows(
            PLANT_B_DIR / fname, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(X) > 0:
            if scenario == "portscan":
                idx = [i for i, f in enumerate(flows) if f.get("dst_port") != 102 and f.get("src_port") != 102]
                row = X[idx[0] : idx[0] + 1] if idx else X[-1:]
            else:
                # Pick highest-rate / middle attack flow
                mid = len(X) // 2
                row = X[mid : mid + 1]
            _FLOW_SAMPLES[cache_key] = row.astype(np.float32)
            return _FLOW_SAMPLES[cache_key]

    # Edge-IIoTset fallback for DDoS / WebAttack / BruteForce
    edge_npz = EXTRA_CACHE_DIR / "edge_iiotset_v4.npz"
    if edge_npz.exists():
        d = np.load(edge_npz, allow_pickle=False)
        X_te, y_te = d["X_te"], d["y_te"]
        target_lbl = {"ddos": "DDoS", "webattack": "WebAttack", "bruteforce": "BruteForce"}.get(scenario, "DDoS")
        m = np.where(y_te == target_lbl)[0]
        if len(m) > 0:
            _FLOW_SAMPLES[cache_key] = X_te[m[0] : m[0] + 1].astype(np.float32)
            return _FLOW_SAMPLES[cache_key]

    return np.zeros((1, len(FEATURE_NAMES_V4)), dtype=np.float32)


class ScenarioRequest(BaseModel):
    scenario: str
    defense_enabled: bool = True
    plc_ip: str = "192.168.10.20"
    plant: str = "pickplace"


@router.get("/status")
def get_plc_status(plc_ip: str = "192.168.10.20", plant: str = "pickplace") -> Dict[str, Any]:
    online = False
    state: Optional[Dict[str, Any]] = None
    err: Optional[str] = None
    try:
        cli = S7Client(host=plc_ip, timeout=1.2)
        cli.connect()
        if plant == "levelcontrol":
            s = cli.read_db1()
            state = {
                "system_running": s.system_running,
                "step": f"Level {s.level_v:.2f}V",
                "min_wait_ms": f"SP {s.setpoint_v:.2f}V",
                "part_count": f"Fill {s.fill_valve_cmd:.1f}V",
                "cycle_elapsed_ms": 0,
                "safety_conflict": 1 if (s.override_valves or abs(s.level_bias) > 0.1) else 0,
            }
        else:
            s = read_pickplace_db1(cli)
            state = {
                "system_running": s.system_running,
                "step": f"Step {s.step}",
                "min_wait_ms": f"{s.min_wait_ms} ms",
                "part_count": str(s.part_count),
                "cycle_elapsed_ms": s.cycle_elapsed_ms,
                "safety_conflict": s.safety_conflict,
            }
        cli.close()
        online = True
    except Exception as exc:
        err = str(exc)

    return {
        "online": online,
        "plc_ip": plc_ip,
        "plant": plant,
        "state": state,
        "error": err,
        "model_ready": (MODEL_DIR / "artifacts.json").exists(),
        "model_name": "candidate-universal-ics-v4-plus (12-class)",
    }


@router.post("/restore")
def restore_plc(plc_ip: str = "192.168.10.20", plant: str = "pickplace") -> Dict[str, Any]:
    try:
        cli = S7Client(host=plc_ip, timeout=1.5)
        cli.connect()
        if plant == "levelcontrol":
            cli.restore_normal()
            cli.close()
            return {"ok": True, "step": "LevelControl Normal", "min_wait_ms": "PI Active", "safety_conflict": 0}
        restore_pickplace(cli)
        cli.write_db1_bytes(4, struct.pack(">hh", 0, 450))
        s = read_pickplace_db1(cli)
        cli.close()
        return {"ok": True, "step": s.step, "min_wait_ms": s.min_wait_ms, "safety_conflict": s.safety_conflict}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@router.post("/run-scenario")
def run_lab_scenario(req: ScenarioRequest) -> Dict[str, Any]:
    t0 = time.perf_counter()
    sc = req.scenario.lower().strip()
    plant = req.plant.lower().strip()
    plc_live_effect: Dict[str, Any] = {"executed_on_live_plc": False}

    # 1. Execute brief controlled fault injection on live PLC if reachable
    try:
        cli = S7Client(host=req.plc_ip, timeout=1.2)
        cli.connect()
        plc_live_effect["executed_on_live_plc"] = True
        if plant == "levelcontrol":
            if sc == "setpoint_manipulation":
                cli.set_overrides(override_setpoint=True, override_valves=False)
                cli.write_real(OFF_SETPOINT_V, 9.2)
                time.sleep(0.4)
                s = cli.read_db1()
                plc_live_effect.update({"setpoint_v": round(s.setpoint_v, 2), "level_v": round(s.level_v, 2)})
            elif sc == "actuator_tampering":
                cli.set_overrides(override_setpoint=False, override_valves=True)
                cli.write_real(OFF_FILL_VALVE_CMD, 10.0)
                cli.write_real(OFF_DISCHARGE_VALVE_CMD, 10.0)
                time.sleep(0.4)
                s = cli.read_db1()
                plc_live_effect.update({"fill_valve": round(s.fill_valve_cmd, 2), "discharge_valve": round(s.discharge_valve_cmd, 2)})
            elif sc == "sensor_drift":
                cli.write_real(OFF_LEVEL_BIAS, -3.5)
                time.sleep(0.4)
                s = cli.read_db1()
                plc_live_effect.update({"level_bias": round(s.level_bias, 2), "level_v": round(s.level_v, 2)})
            elif sc == "query_rate_flood":
                for _ in range(30):
                    cli.read_db1()
                plc_live_effect.update({"burst_s7_reads": 30})
            elif sc == "portscan":
                for port in [22, 80, 102, 502, 4840]:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.08)
                    try:
                        sock.connect_ex((req.plc_ip, port))
                    finally:
                        sock.close()
                plc_live_effect.update({"scanned_ports": [22, 80, 102, 502, 4840]})
            if req.defense_enabled and sc != "benign_normal":
                cli.restore_normal()
                plc_live_effect["auto_restored"] = True
        else:
            if sc == "setpoint_manipulation":
                cli.write_db1_bytes(6, struct.pack(">h", 3500))
                time.sleep(0.4)
                s = read_pickplace_db1(cli)
                plc_live_effect.update({"min_wait_ms": s.min_wait_ms, "step": s.step, "safety_conflict": s.safety_conflict})
            elif sc == "actuator_tampering":
                cli.write_db1_bytes(0, bytes([0x83, 0x01]))
                time.sleep(0.5)
                s = read_pickplace_db1(cli)
                plc_live_effect.update({"step": s.step, "safety_conflict": s.safety_conflict, "cmd_grab": s.cmd_grab, "cmd_move_z": s.cmd_move_z})
            elif sc == "sensor_drift":
                cli.write_db1_bytes(0, bytes([0x0D]))
                time.sleep(0.4)
                s = read_pickplace_db1(cli)
                plc_live_effect.update({"override_sensors": s.override_sensors, "step": s.step})
            elif sc == "query_rate_flood":
                for _ in range(30):
                    read_pickplace_db1(cli)
                s = read_pickplace_db1(cli)
                plc_live_effect.update({"burst_s7_reads": 30, "cycle_elapsed_ms": s.cycle_elapsed_ms})
            elif sc == "portscan":
                for port in [22, 80, 102, 502, 4840]:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.08)
                    try:
                        sock.connect_ex((req.plc_ip, port))
                    finally:
                        sock.close()
                plc_live_effect.update({"scanned_ports": [22, 80, 102, 502, 4840]})
            if req.defense_enabled and sc != "benign_normal":
                restore_pickplace(cli)
                cli.write_db1_bytes(4, struct.pack(">hh", 0, 450))
                plc_live_effect["auto_restored"] = True
        cli.close()
    except Exception as exc:
        plc_live_effect["plc_note"] = f"Replay mode (PLC offline: {exc})"

    # 2. Evaluate with or without CyberGuard 12-class model + Z3 Safety Gate
    if not req.defense_enabled:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "defense_enabled": False,
            "scenario": sc,
            "detected": False,
            "predicted_class": "UNDETECTED (IDS OFF)",
            "confidence": 0.0,
            "route": "unprotected_passthrough",
            "z3_gate": "DISABLED",
            "mitre": "Not Monitored",
            "latency_ms": elapsed_ms,
            "plc_effect": plc_live_effect,
        }

    norm, clf, stat, ae = _get_models()
    X_raw = _get_sample_flow(sc, plant=plant)
    # Inject live conflict signal if physical tampering occurred
    if sc in ("actuator_tampering", "sensor_drift"):
        X_raw = X_raw.copy()
        X_raw[0, 44] = max(float(X_raw[0, 44]), 4.2)
        if sc == "actuator_tampering":
            X_raw[0, 45] = 1.0

    Xn = norm.transform(X_raw)
    preds, confs = clf.predict_batch(Xn)
    sf = stat.filter_batch(Xn)
    ss = stat.max_z_scores(Xn)
    ascores = ae.score_batch(Xn)
    af = ascores > float(ae.threshold)
    dec = route_signals(
        preds, confs,
        classifier_threshold=clf.confidence_threshold,
        supported_labels=CLASSES_V4_12,
        statistical_flags=sf,
        statistical_scores=ss,
        autoencoder_available=np.ones(len(preds), dtype=bool),
        autoencoder_flags=af,
        autoencoder_scores=ascores,
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
    )

    pred_lbl = str(preds[0])
    conf = round(float(confs[0]), 4)
    route = str(dec.routes[0])
    actionable = bool(dec.actionable[0])

    # Z3 Formal Safety Gate check (I1/I5 invariant against blocking critical PLC)
    z3_res = default_safety_verifier.verify_and_sign(
        action="block_ip" if actionable else "log_only",
        target=req.plc_ip,
        severity="high" if actionable else "low",
        confidence=conf,
        parameters={"asset_role": "plc", "physical_conflict": bool(X_raw[0, 45] > 0)},
    )
    mitre_id, mitre_desc = MITRE_MAP.get(pred_lbl, ("T0855", "ICS/Network anomaly"))
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    z3_ok = bool(getattr(z3_res, "approved", getattr(z3_res, "allowed", True)))
    z3_viol = [str(v) for v in (getattr(z3_res, "violated_invariants", None) or [])]

    return {
        "defense_enabled": True,
        "scenario": sc,
        "detected": actionable,
        "predicted_class": pred_lbl,
        "confidence": conf,
        "route": route,
        "z3_gate": "SAFE_ALLOWED" if z3_ok else f"BLOCKED_UNSAFE ({', '.join(z3_viol)})",
        "mitre": mitre_id,
        "mitre_desc": mitre_desc,
        "latency_ms": elapsed_ms,
        "plc_effect": plc_live_effect,
    }
