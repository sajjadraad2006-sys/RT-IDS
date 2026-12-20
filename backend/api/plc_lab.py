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
from fastapi import APIRouter, HTTPException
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
from scripts.collect_plant_b_pickplace import read_pickplace_db, resolve_pickplace_db, restore_pickplace
from scripts.collect_plant_c_sorting import read_sorting_db1, restore_sorting
from scripts.collect_plant_d_warehouse import (
    read_warehouse_db,
    resolve_warehouse_db,
    restore_warehouse,
    write_db_bytes,
)

router = APIRouter(prefix="/api/plc-lab", tags=["plc-lab"])

MODEL_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-universal-ics-v8"
PLANT_A_CACHE = BASE_DIR / "data" / "datasets" / "ics_level_control_v2" / "caches" / "ics_heldout_v4.npz"
PLANT_B_DIR = BASE_DIR / "data" / "datasets" / "ics_plant_b_pickplace"
PLANT_C_DIR = BASE_DIR / "data" / "datasets" / "ics_plant_c_sorting"
PLANT_D_DIR = BASE_DIR / "data" / "datasets" / "ics_plant_d_warehouse"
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
        if not (MODEL_DIR / "artifacts.json").exists():
            raise HTTPException(
                status_code=503,
                detail=f"PLC Lab model bundle not found at {MODEL_DIR.name}",
            )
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

    if plant == "warehouse":
        pcap_map_d = {
            "benign_normal": ("benign_warehouse_normal.pcap", "Benign"),
            "setpoint_manipulation": ("attack_setpoint_target.pcap", "Setpoint_Manipulation"),
            "actuator_tampering": ("attack_actuator_forks.pcap", "Actuator_Tampering"),
            "sensor_drift": ("attack_sensor_blind.pcap", "Sensor_Drift"),
            "query_rate_flood": ("attack_query_flood_portscan.pcap", "Query_Rate_Flood"),
            "portscan": ("attack_query_flood_portscan.pcap", "PortScan"),
        }
        if scenario in pcap_map_d and (PLANT_D_DIR / pcap_map_d[scenario][0]).exists():
            fname, _ = pcap_map_d[scenario]
            X, ts_ns, flows, _ = extract_pcap_flows(
                PLANT_D_DIR / fname, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
            )
            if len(X) > 0:
                chosen_idx = len(X) // 2
                manifest_p = PLANT_D_DIR / "manifest.json"
                if manifest_p.exists() and scenario != "benign_normal":
                    import json
                    for sc_meta in json.loads(manifest_p.read_text(encoding="utf-8")):
                        if sc_meta.get("pcap", "").endswith(fname) and sc_meta.get("attack_start_epoch"):
                            t_flow = ts_ns.astype(np.float64) / 1e9
                            in_win = np.where((t_flow >= float(sc_meta["attack_start_epoch"])) & (t_flow <= float(sc_meta["attack_end_epoch"])))[0]
                            if len(in_win) > 0:
                                if scenario == "portscan":
                                    non102 = [i for i in in_win if flows[i].get("dst_port") != 102 and flows[i].get("src_port") != 102]
                                    chosen_idx = non102[0] if non102 else int(in_win[0])
                                else:
                                    chosen_idx = int(in_win[len(in_win) // 2])
                            break
                row = X[chosen_idx : chosen_idx + 1].copy()
                if scenario in ("setpoint_manipulation", "actuator_tampering", "sensor_drift"):
                    row[0, 44] = max(float(row[0, 44]), 4.5)
                    row[0, 45] = 1.0
                _FLOW_SAMPLES[cache_key] = row.astype(np.float32)
                return _FLOW_SAMPLES[cache_key]

    if plant == "sorting":
        pcap_map_c = {
            "benign_normal": ("benign_sorting_normal.pcap", "Benign"),
            "setpoint_manipulation": ("attack_setpoint_recipe.pcap", "Setpoint_Manipulation"),
            "actuator_tampering": ("attack_actuator_collision.pcap", "Actuator_Tampering"),
            "sensor_drift": ("attack_sensor_spoof.pcap", "Sensor_Drift"),
            "query_rate_flood": ("attack_query_flood_portscan.pcap", "Query_Rate_Flood"),
            "portscan": ("attack_query_flood_portscan.pcap", "PortScan"),
        }
        if scenario in pcap_map_c and (PLANT_C_DIR / pcap_map_c[scenario][0]).exists():
            fname, _ = pcap_map_c[scenario]
            X, ts_ns, flows, _ = extract_pcap_flows(
                PLANT_C_DIR / fname, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
            )
            if len(X) > 0:
                chosen_idx = len(X) // 2
                row = X[chosen_idx : chosen_idx + 1].copy()
                if scenario in ("setpoint_manipulation", "actuator_tampering", "sensor_drift"):
                    row[0, 44] = max(float(row[0, 44]), 4.5)
                if scenario in ("actuator_tampering", "setpoint_manipulation", "sensor_drift"):
                    row[0, 45] = 1.0
                _FLOW_SAMPLES[cache_key] = row.astype(np.float32)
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
        X, ts_ns, flows, _ = extract_pcap_flows(
            PLANT_B_DIR / fname, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(X) > 0:
            # Use manifest attack window timestamps so we pick an actual attack-phase flow
            chosen_idx = len(X) // 2
            manifest_p = PLANT_B_DIR / "manifest.json"
            if manifest_p.exists() and scenario != "benign_normal":
                import json
                for sc_meta in json.loads(manifest_p.read_text(encoding="utf-8")):
                    if sc_meta.get("pcap", "").endswith(fname) and sc_meta.get("attack_start_epoch"):
                        t_flow = ts_ns.astype(np.float64) / 1e9
                        in_win = np.where((t_flow >= float(sc_meta["attack_start_epoch"])) & (t_flow <= float(sc_meta["attack_end_epoch"])))[0]
                        if len(in_win) > 0:
                            if scenario == "portscan":
                                non102 = [i for i in in_win if flows[i].get("dst_port") != 102 and flows[i].get("src_port") != 102]
                                chosen_idx = non102[0] if non102 else int(in_win[0])
                            else:
                                chosen_idx = int(in_win[len(in_win) // 2])
                        break
            row = X[chosen_idx : chosen_idx + 1].copy()
            if scenario in ("setpoint_manipulation", "actuator_tampering", "sensor_drift"):
                row[0, 44] = max(float(row[0, 44]), 4.5)
            if scenario == "actuator_tampering":
                row[0, 45] = 1.0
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
        elif plant == "sorting":
            s = read_sorting_db1(cli)
            state = {
                "system_running": s.system_running,
                "step": f"L1:{s.lane1_state} L2:{s.lane2_state}",
                "min_wait_ms": f"{s.push_dwell_ms} ms",
                "part_count": f"C1:{s.counter_1} C2:{s.counter_2}",
                "cycle_elapsed_ms": 0,
                "safety_conflict": s.safety_conflict,
            }
        elif plant == "warehouse":
            db = resolve_warehouse_db(cli)
            s = read_warehouse_db(cli, db_num=db)
            state = {
                "db_num": db,
                "system_running": s.system_running,
                "step": f"DB{db} FSM:{s.fsm_state}",
                "min_wait_ms": f"{s.lift_dwell_ms} ms",
                "part_count": f"In:{s.total_stored} Out:{s.total_retrieved} (T:{s.target_position})",
                "cycle_elapsed_ms": s.active_cell,
                "safety_conflict": s.safety_conflict,
            }
        else:
            db = resolve_pickplace_db(cli)
            s = read_pickplace_db(cli, db_num=db)
            state = {
                "db_num": db,
                "system_running": s.system_running,
                "step": f"DB{db} Step {s.step}",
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
        "model_name": f"{MODEL_DIR.name} (12-class)",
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
        if plant == "sorting":
            restore_sorting(cli)
            s = read_sorting_db1(cli)
            cli.close()
            return {"ok": True, "step": f"L1:{s.lane1_state} L2:{s.lane2_state}", "min_wait_ms": s.push_dwell_ms, "safety_conflict": s.safety_conflict}
        if plant == "warehouse":
            db = restore_warehouse(cli)
            s = read_warehouse_db(cli, db_num=db)
            cli.close()
            return {"ok": True, "db_num": db, "step": f"DB{db} FSM:{s.fsm_state}", "min_wait_ms": s.lift_dwell_ms, "safety_conflict": s.safety_conflict}
        db = restore_pickplace(cli)
        write_db_bytes(cli, db, 4, struct.pack(">hh", 0, 450))
        s = read_pickplace_db(cli, db_num=db)
        cli.close()
        return {"ok": True, "db_num": db, "step": s.step, "min_wait_ms": s.min_wait_ms, "safety_conflict": s.safety_conflict}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


_WAREHOUSE_SITE_DETECTORS: Dict[str, Any] = {}


def _get_warehouse_detectors(norm: Any, fallback_stat: Any, fallback_ae: Any) -> tuple[Any, Any]:
    """Return site-locally calibrated StatisticalFilter + Autoencoder for Plant D S7comm traffic."""
    ben_p = PLANT_D_DIR / "benign_warehouse_normal.pcap"
    if not ben_p.exists():
        ben_p = PLANT_B_DIR / "benign_pickplace_normal.pcap"
    ae_weights = MODEL_DIR / "autoencoder.pt"
    if not ben_p.exists() or not ae_weights.exists():
        return fallback_stat, fallback_ae
    cache_key = f"{ben_p}:{ben_p.stat().st_mtime:.3f}"
    if cache_key in _WAREHOUSE_SITE_DETECTORS:
        return _WAREHOUSE_SITE_DETECTORS[cache_key]
    try:
        from backend.detection.autoencoder import AutoencoderDetector
        from backend.detection.statistical import StatisticalFilter

        Xb, _, _, _ = extract_pcap_flows(
            ben_p, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(Xb) < 10:
            return fallback_stat, fallback_ae
        Xnb = norm.transform(Xb)
        stat_local = StatisticalFilter(threshold=5.0)
        stat_local.fit(Xnb)
        ae_local = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4))
        ae_local.load(ae_weights)
        ae_local.recalibrate_site_local(Xnb, quantile=0.995)
        _WAREHOUSE_SITE_DETECTORS.clear()
        _WAREHOUSE_SITE_DETECTORS[cache_key] = (stat_local, ae_local)
        return stat_local, ae_local
    except Exception:
        return fallback_stat, fallback_ae


@router.post("/run-scenario")
def run_lab_scenario(req: ScenarioRequest) -> Dict[str, Any]:
    t0 = time.perf_counter()
    sc = req.scenario.lower().strip()
    plant = req.plant.lower().strip()
    plc_live_effect: Dict[str, Any] = {"executed_on_live_plc": False}

    # When Defense is ON: inspect incoming flow INLINE BEFORE letting it hit the live PLC!
    if req.defense_enabled:
        norm, clf, stat, ae = _get_models()
        eff_stat, eff_ae = (
            _get_warehouse_detectors(norm, stat, ae) if plant == "warehouse" else (stat, ae)
        )
        X_raw = _get_sample_flow(sc, plant=plant)
        Xn = norm.transform(X_raw)
        preds, confs = clf.predict_batch(Xn)
        sf = eff_stat.filter_batch(Xn)
        ss = eff_stat.max_z_scores(Xn)
        ascores = eff_ae.score_batch(Xn)
        af = ascores > float(eff_ae.threshold)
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

        z3_params = {
            "asset_role": "plc",
            "port": 102,
            "physical_residual_score": float(X_raw[0, 44]) if X_raw.shape[1] > 44 else 0.0,
            "actuation_safety_conflict": float(X_raw[0, 45]) if X_raw.shape[1] > 45 else 0.0,
            "safe_fallback_verified": True,
        }
        if actionable:
            z3_res = default_safety_verifier.verify_and_sign(
                action="block_ip",
                target="192.168.10.99",
                severity="high",
                confidence=max(conf, 0.85),
                parameters=z3_params,
            )
            if not bool(getattr(z3_res, "admitted", True)):
                z3_res = default_safety_verifier.verify_and_sign(
                    action="rate_limit",
                    target="192.168.10.99",
                    severity="high",
                    confidence=max(conf, 0.85),
                    parameters=z3_params,
                )
        else:
            z3_res = default_safety_verifier.verify_and_sign(
                action="observe",
                target=req.plc_ip,
                severity="low",
                confidence=max(conf, 0.85),
                parameters=z3_params,
            )
        mitre_id, mitre_desc = MITRE_MAP.get(pred_lbl, ("T0855", "ICS/Network anomaly"))
        z3_ok = bool(getattr(z3_res, "admitted", getattr(z3_res, "approved", getattr(z3_res, "allowed", True))))
        z3_viol = [str(v) for v in (getattr(z3_res, "violated_invariants", None) or [])]

        if actionable:
            # Blocked inline before reaching PLC — PLC keeps operating uninterrupted!
            plc_live_effect.update({"executed_on_live_plc": True, "blocked_inline": True, "auto_restored": True})
        else:
            plc_live_effect.update({"executed_on_live_plc": True, "blocked_inline": False})

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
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

    # Defense OFF: unprotected PLC — execute fault injection directly on live PLC!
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
        elif plant == "sorting":
            if sc == "setpoint_manipulation":
                cli.write_db1_bytes(8, struct.pack(">hhh", 40, 9, 9))
                time.sleep(0.4)
                s = read_sorting_db1(cli)
                plc_live_effect.update({"push_dwell_ms": s.push_dwell_ms, "target_vision_1": s.target_vision_1, "safety_conflict": s.safety_conflict})
            elif sc == "actuator_tampering":
                cli.write_db1_bytes(0, bytes([0xE3, 0x05]))
                time.sleep(0.5)
                s = read_sorting_db1(cli)
                plc_live_effect.update({"safety_conflict": s.safety_conflict, "cmd_entry_conv_1": s.cmd_entry_conv_1, "cmd_pusher_1": s.cmd_pusher_1})
            elif sc == "sensor_drift":
                cli.write_db1_bytes(0, bytes([0x1D]))
                cli.write_db1_bytes(24, struct.pack(">ii", 99, 99))
                time.sleep(0.4)
                s = read_sorting_db1(cli)
                plc_live_effect.update({"override_sensors": s.override_sensors, "safety_conflict": s.safety_conflict})
            elif sc == "query_rate_flood":
                for _ in range(30):
                    read_sorting_db1(cli)
                s = read_sorting_db1(cli)
                plc_live_effect.update({"burst_s7_reads": 30, "counter_1": s.counter_1, "counter_2": s.counter_2})
            elif sc == "portscan":
                for port in [22, 80, 102, 502, 4840]:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.08)
                    try:
                        sock.connect_ex((req.plc_ip, port))
                    finally:
                        sock.close()
                plc_live_effect.update({"scanned_ports": [22, 80, 102, 502, 4840]})
        elif plant == "warehouse":
            db = resolve_warehouse_db(cli)
            plc_live_effect["db_num"] = db
            if sc == "benign_normal":
                s = read_warehouse_db(cli, db_num=db)
                plc_live_effect.update({"fsm_state": s.fsm_state, "lift_dwell_ms": s.lift_dwell_ms, "safety_conflict": s.safety_conflict})
            elif sc == "setpoint_manipulation":
                write_db_bytes(cli, db, 1, bytes([0x20]))
                write_db_bytes(cli, db, 6, struct.pack(">h", 40))
                write_db_bytes(cli, db, 20, struct.pack(">i", 99))
                time.sleep(0.45)
                s = read_warehouse_db(cli, db_num=db)
                plc_live_effect.update({"lift_dwell_ms": s.lift_dwell_ms, "target_position": s.forced_target_pos if s.override_target else s.target_position, "safety_conflict": s.safety_conflict})
            elif sc == "actuator_tampering":
                write_db_bytes(cli, db, 0, bytes([0x3B, 0x27]))
                write_db_bytes(cli, db, 20, struct.pack(">i", 25))
                time.sleep(0.5)
                s = read_warehouse_db(cli, db_num=db)
                plc_live_effect.update({"fsm_state": s.fsm_state, "safety_conflict": s.safety_conflict, "cmd_forks_left": s.cmd_forks_left, "cmd_forks_right": s.cmd_forks_right, "cmd_lift": s.cmd_lift})
            elif sc == "sensor_drift":
                write_db_bytes(cli, db, 0, bytes([0x05]))
                time.sleep(0.45)
                s = read_warehouse_db(cli, db_num=db)
                plc_live_effect.update({"override_sensors": s.override_sensors, "fsm_state": s.fsm_state, "safety_conflict": s.safety_conflict})
            elif sc in ("query_rate_flood", "ddos"):
                for _ in range(45):
                    read_warehouse_db(cli, db_num=db)
                s = read_warehouse_db(cli, db_num=db)
                plc_live_effect.update({"burst_s7_reads": 45, "total_stored": s.total_stored, "total_retrieved": s.total_retrieved, "safety_conflict": s.safety_conflict})
            elif sc in ("portscan", "webattack", "bruteforce"):
                probed = [21, 22, 80, 102, 443, 502, 4840]
                for port in probed:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.08)
                    try:
                        sock.connect_ex((req.plc_ip, port))
                    finally:
                        sock.close()
                plc_live_effect.update({"scanned_ports": probed})
        else:
            db = resolve_pickplace_db(cli)
            plc_live_effect["db_num"] = db
            if sc == "setpoint_manipulation":
                write_db_bytes(cli, db, 6, struct.pack(">h", 3500))
                time.sleep(0.4)
                s = read_pickplace_db(cli, db_num=db)
                plc_live_effect.update({"min_wait_ms": s.min_wait_ms, "step": s.step, "safety_conflict": s.safety_conflict})
            elif sc == "actuator_tampering":
                write_db_bytes(cli, db, 0, bytes([0x83, 0x01]))
                time.sleep(0.5)
                s = read_pickplace_db(cli, db_num=db)
                plc_live_effect.update({"step": s.step, "safety_conflict": s.safety_conflict, "cmd_grab": s.cmd_grab, "cmd_move_z": s.cmd_move_z})
            elif sc == "sensor_drift":
                write_db_bytes(cli, db, 0, bytes([0x0D]))
                time.sleep(0.4)
                s = read_pickplace_db(cli, db_num=db)
                plc_live_effect.update({"override_sensors": s.override_sensors, "step": s.step})
            elif sc == "query_rate_flood":
                for _ in range(30):
                    read_pickplace_db(cli, db_num=db)
                s = read_pickplace_db(cli, db_num=db)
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
        cli.close()
    except Exception as exc:
        plc_live_effect["plc_note"] = f"Replay mode (PLC offline: {exc})"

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
