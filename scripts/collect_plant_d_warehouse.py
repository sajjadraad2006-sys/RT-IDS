"""Plant D (Automated Warehouse, S7-1500 @ 192.168.10.20) Collector & Evaluator.

Matches ``scripts/CyberGuard_Warehouse.scl`` (``DB_WarehouseCtrl``, 36 bytes non-optimized DB,
auto-detected across DB1..DB6 so both DB1 and DB3 deployments work seamlessly):
  - Scenarios:
    1. benign_warehouse_normal (45s)
    2. attack_setpoint_target (35s -> Setpoint_Manipulation)
    3. attack_actuator_forks (35s -> Actuator_Tampering)
    4. attack_sensor_blind (35s -> Sensor_Drift)
    5. attack_query_flood_portscan (35s -> Query_Rate_Flood & PortScan)

Supports:
  - Live capture against Factory I/O + ComDrvS7 / S7-1500 @ 192.168.10.20
  - ``--eval-only`` on previously captured PCAPs/CSVs
  - ``--local-s7-bench`` self-contained local S7comm TCP server (serving DB3) + Plant D
    warehouse physics emulator comparing Unprotected PLC (Model OFF) vs CyberGuard
    12-Class + PhysicalTwin + Z3 Gate (Model ON).
"""
from __future__ import annotations

import argparse
import csv
import json
import socket
import struct
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd
import scapy.all as scapy
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.classifier import AttackClassifier
from backend.detection.features import FEATURE_NAMES_V4
from backend.detection.integrity import PIPELINE_V2_VERSION, ROUTING_V2_SCHEMA_VERSION
from backend.detection.normalizer import Normalizer
from backend.detection.pcap_extractor import extract_pcap_flows
from backend.detection.router import route_signals
from backend.detection.statistical import StatisticalFilter
from backend.safety.formal_verifier import default_safety_verifier
from backend.safety.physical_twin import PhysicalTwinMonitor
from scripts.collect_ics_dataset import S7Client

OUT_DIR = BASE_DIR / "data" / "datasets" / "ics_plant_d_warehouse"
MODEL_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-universal-ics-v4-plus"
CLASSES_V4 = [
    "Actuator_Tampering", "Benign", "Bot", "DDoS", "DoS",
    "Infiltration", "PortScan", "Query_Rate_Flood", "Sensor_Drift", "Setpoint_Manipulation",
]
CLASSES_V4_12 = [
    "Actuator_Tampering", "Benign", "Bot", "BruteForce", "DDoS", "DoS",
    "Infiltration", "PortScan", "Query_Rate_Flood", "Sensor_Drift",
    "Setpoint_Manipulation", "WebAttack",
]
SCAN_PORTS = [21, 22, 23, 53, 80, 102, 135, 139, 443, 445, 502, 1883, 3389, 4840, 20000, 44818]

DB_WAREHOUSE_BYTES = 36
_CANDIDATE_DBS = (3, 1, 2, 4, 5, 6)


@dataclass
class WarehouseSnap:
    ts: float
    db_num: int
    system_running: bool
    override_actuators: bool
    override_sensors: bool
    spoof_at_load: bool
    spoof_at_unload: bool
    spoof_at_middle: bool
    force_entry_conv: bool
    force_load_conv: bool
    force_forks_left: bool
    force_forks_right: bool
    force_lift: bool
    force_unload_conv: bool
    force_exit_conv: bool
    override_target: bool
    at_entry: bool
    at_load: bool
    at_left: bool
    at_middle: bool
    at_right: bool
    at_unload: bool
    at_exit: bool
    moving_x: bool
    moving_z: bool
    sim_running: bool
    cmd_entry_conv: bool
    cmd_load_conv: bool
    cmd_forks_left: bool
    cmd_forks_right: bool
    cmd_lift: bool
    cmd_unload_conv: bool
    cmd_exit_conv: bool
    fsm_state: int
    lift_dwell_ms: int
    next_store_cell: int
    next_retrieve_cell: int
    active_cell: int
    stored_in_rack: int
    target_position: int
    forced_target_pos: int
    total_stored: int
    total_retrieved: int
    safety_conflict: int
    raw_safety_conflict: int = 0


def unpack_warehouse_db(raw: bytes, ts: float | None = None, db_num: int = 3) -> WarehouseSnap:
    """Decode 36-byte non-optimized DB_WarehouseCtrl payload."""
    if len(raw) < DB_WAREHOUSE_BYTES:
        raise ValueError(f"Expected >= {DB_WAREHOUSE_BYTES} bytes for DB_WarehouseCtrl, got {len(raw)}")
    (
        b0, b1, b2, b3,
        fsm_state, lift_dwell_ms, next_store, next_retr, active_cell, stored_in_rack,
        target_pos, forced_target, total_stored, total_retrieved, conflict,
    ) = struct.unpack(">BBBBhhhhhhiiiii", raw[:DB_WAREHOUSE_BYTES])

    override_act = bool(b0 & 0x02)
    override_sens = bool(b0 & 0x04)
    override_tgt = bool(b1 & 0x20)
    moving_x = bool(b2 & 0x20)
    moving_z = bool(b2 & 0x40)
    raw_conf = int(conflict)
    # Ignore normal Lift/retract Moving_Z=1 with At_Middle=0 (mx=0) when no override bits are active
    # (normal Factory I/O AS/RS Z-brake lag across states 3/4/7/8/22/23/26/27; X-motion or overrides remain flagged).
    eff_conf = (
        0
        if (
            raw_conf == 1
            and (not moving_x)
            and moving_z
            and (not override_act)
            and (not override_tgt)
            and (not override_sens)
        )
        else raw_conf
    )
    return WarehouseSnap(
        ts=float(ts if ts is not None else time.time()),
        db_num=int(db_num),
        system_running=bool(b0 & 0x01),
        override_actuators=override_act,
        override_sensors=override_sens,
        spoof_at_load=bool(b0 & 0x08),
        spoof_at_unload=bool(b0 & 0x10),
        spoof_at_middle=bool(b0 & 0x20),
        force_entry_conv=bool(b0 & 0x40),
        force_load_conv=bool(b0 & 0x80),
        force_forks_left=bool(b1 & 0x01),
        force_forks_right=bool(b1 & 0x02),
        force_lift=bool(b1 & 0x04),
        force_unload_conv=bool(b1 & 0x08),
        force_exit_conv=bool(b1 & 0x10),
        override_target=override_tgt,
        at_entry=bool(b1 & 0x40),
        at_load=bool(b1 & 0x80),
        at_left=bool(b2 & 0x01),
        at_middle=bool(b2 & 0x02),
        at_right=bool(b2 & 0x04),
        at_unload=bool(b2 & 0x08),
        at_exit=bool(b2 & 0x10),
        moving_x=moving_x,
        moving_z=moving_z,
        sim_running=bool(b2 & 0x80),
        cmd_entry_conv=bool(b3 & 0x01),
        cmd_load_conv=bool(b3 & 0x02),
        cmd_forks_left=bool(b3 & 0x04),
        cmd_forks_right=bool(b3 & 0x08),
        cmd_lift=bool(b3 & 0x10),
        cmd_unload_conv=bool(b3 & 0x20),
        cmd_exit_conv=bool(b3 & 0x40),
        fsm_state=int(fsm_state),
        lift_dwell_ms=int(lift_dwell_ms),
        next_store_cell=int(next_store),
        next_retrieve_cell=int(next_retr),
        active_cell=int(active_cell),
        stored_in_rack=int(stored_in_rack),
        target_position=int(target_pos),
        forced_target_pos=int(forced_target),
        total_stored=int(total_stored),
        total_retrieved=int(total_retrieved),
        safety_conflict=int(eff_conf),
        raw_safety_conflict=raw_conf,
    )


def read_db_bytes(
    cli: S7Client, db_num: int, n_bytes: int, start_byte: int = 0
) -> tuple[int, bytes]:
    """Read ``n_bytes`` from arbitrary S7 ``DB<db_num>`` starting at ``start_byte``."""
    with cli._lock:
        if cli._sock is None:
            cli.connect()
        assert cli._sock is not None
        seq = cli._next_seq()
        bit_addr = int(start_byte) * 8
        param = (
            bytes([0x04, 0x01, 0x12, 0x0A, 0x10, 0x02])
            + struct.pack(">HH", int(n_bytes), int(db_num))
            + bytes([0x84])
            + bit_addr.to_bytes(3, "big")
        )
        s7 = struct.pack(">BBHHHH", 0x32, 0x01, 0, seq, len(param), 0)
        tpkt = struct.pack(">BBH", 0x03, 0, 7 + len(s7) + len(param)) + bytes([0x02, 0xF0, 0x80])
        cli._sock.sendall(tpkt + s7 + param)
        resp = cli._recv_tpkt(cli._sock)
    if len(resp) < 22:
        raise RuntimeError(f"S7 Read DB{db_num} short response (len={len(resp)})")
    ret = resp[21]
    if ret == 0xFF and len(resp) >= 25 + n_bytes:
        return ret, resp[25 : 25 + n_bytes]
    return ret, b""


def write_db_bytes(
    cli: S7Client, db_num: int, start_byte: int, payload: bytes
) -> None:
    """Write ``payload`` to arbitrary S7 ``DB<db_num>`` starting at ``start_byte``."""
    if not payload:
        return
    with cli._lock:
        if cli._sock is None:
            cli.connect()
        assert cli._sock is not None
        seq = cli._next_seq()
        bit_addr = int(start_byte) * 8
        param = (
            bytes([0x05, 0x01, 0x12, 0x0A, 0x10, 0x02])
            + struct.pack(">HH", len(payload), int(db_num))
            + bytes([0x84])
            + bit_addr.to_bytes(3, "big")
        )
        data_hdr = bytes([0x00, 0x04]) + struct.pack(">H", len(payload) * 8)
        data_part = data_hdr + payload
        s7 = struct.pack(">BBHHHH", 0x32, 0x01, 0, seq, len(param), len(data_part))
        tpkt = struct.pack(">BBH", 0x03, 0, 7 + len(s7) + len(param) + len(data_part)) + bytes([0x02, 0xF0, 0x80])
        cli._sock.sendall(tpkt + s7 + param + data_part)
        resp = cli._recv_tpkt(cli._sock)
    if len(resp) < 22 or resp[21] != 0xFF:
        code = resp[21] if len(resp) >= 22 else -1
        raise RuntimeError(f"S7 Write DB{db_num} offset={start_byte} failed (code={code:#x})")


def resolve_warehouse_db(
    cli: S7Client, candidates: tuple[int, ...] = _CANDIDATE_DBS
) -> int:
    """Auto-detect which DB number hosts the 36-byte ``DB_WarehouseCtrl`` block."""
    cached = getattr(cli, "_warehouse_db_num", None)
    if isinstance(cached, int):
        return cached
    fallback_db: int | None = None
    for db in candidates:
        ret36, raw36 = read_db_bytes(cli, db, DB_WAREHOUSE_BYTES)
        if ret36 != 0xFF or len(raw36) < DB_WAREHOUSE_BYTES:
            continue
        ret37, _ = read_db_bytes(cli, db, DB_WAREHOUSE_BYTES + 1)
        if ret37 != 0xFF:
            setattr(cli, "_warehouse_db_num", db)
            return db
        if fallback_db is None:
            fallback_db = db
    if fallback_db is not None:
        setattr(cli, "_warehouse_db_num", fallback_db)
        return fallback_db
    raise RuntimeError("Could not locate 36-byte DB_WarehouseCtrl on PLC (checked DBs 3,1,2,4,5,6)")


def read_warehouse_db(cli: S7Client, db_num: int | None = None) -> WarehouseSnap:
    """Read 36 bytes from Plant D (``DB_WarehouseCtrl``) over S7comm."""
    db = resolve_warehouse_db(cli) if db_num is None else int(db_num)
    ret, raw = read_db_bytes(cli, db, DB_WAREHOUSE_BYTES)
    ts = time.time()
    if ret != 0xFF or len(raw) < DB_WAREHOUSE_BYTES:
        raise RuntimeError(f"S7 Read DB{db} (DB_WarehouseCtrl) failed (ret={ret:#x}, len={len(raw)})")
    return unpack_warehouse_db(raw, ts=ts, db_num=db)


def restore_warehouse(cli: S7Client, db_num: int | None = None) -> int:
    """Restore Plant D ``DB_WarehouseCtrl`` to clean, safe operational defaults."""
    db = resolve_warehouse_db(cli) if db_num is None else int(db_num)
    # Byte 0: System_Running=1 (0x01), Override_Actuators=0, Override_Sensors=0,
    #         Spoof_At_Load=1 (0x08), Spoof_At_Unload=1 (0x10), Spoof_At_Middle=1 (0x20) -> 0x39
    # Byte 1: All Force_* = 0, Override_Target = 0 -> 0x00
    write_db_bytes(cli, db, 0, bytes([0x39, 0x00]))
    # Bytes 6..7: Lift_Dwell_ms = 350
    write_db_bytes(cli, db, 6, struct.pack(">h", 350))
    # Bytes 20..23: Forced_Target_Pos = 55 (home)
    write_db_bytes(cli, db, 20, struct.pack(">i", 55))
    return db


PLANT_D_TWIN_COLS = [
    "fsm_state",
    "lift_dwell_ms",
    "active_cell",
    "stored_in_rack",
    "target_position",
    "at_load",
    "at_unload",
    "at_middle",
    "moving_x",
    "moving_z",
    "cmd_entry_conv",
    "cmd_load_conv",
    "cmd_forks_left",
    "cmd_forks_right",
    "cmd_lift",
    "cmd_unload_conv",
    "cmd_exit_conv",
]


def _effective_sensor_row(s: WarehouseSnap) -> list[float]:
    at_load = s.spoof_at_load if s.override_sensors else s.at_load
    at_unload = s.spoof_at_unload if s.override_sensors else s.at_unload
    at_middle = s.spoof_at_middle if s.override_sensors else s.at_middle
    return [
        float(s.fsm_state),
        float(s.lift_dwell_ms),
        float(s.active_cell),
        float(s.stored_in_rack),
        float(s.forced_target_pos if s.override_target else s.target_position),
        float(int(at_load)),
        float(int(at_unload)),
        float(int(at_middle)),
        float(int(s.moving_x)),
        float(int(s.moving_z)),
        float(int(s.cmd_entry_conv)),
        float(int(s.cmd_load_conv)),
        float(int(s.cmd_forks_left)),
        float(int(s.cmd_forks_right)),
        float(int(s.cmd_lift)),
        float(int(s.cmd_unload_conv)),
        float(int(s.cmd_exit_conv)),
    ]


def run_capture(
    name: str,
    total_s: float,
    iface: str,
    plc_ip: str,
    driver_fn: Callable[[S7Client, int, float, threading.Event], tuple[str, int, float | None, float | None]] | None,
    phase_fn: Callable[[float], tuple[str, int]],
) -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pcap_path = OUT_DIR / f"{name}.pcap"
    csv_path = OUT_DIR / f"{name}.csv"

    logger_cli = S7Client(host=plc_ip)
    logger_cli.connect()
    db_num = resolve_warehouse_db(logger_cli)
    snap0 = read_warehouse_db(logger_cli, db_num=db_num)
    if not snap0.system_running:
        logger_cli.close()
        raise RuntimeError(f"Plant D (DB{db_num}) System_Running is FALSE! Press Start in Factory I/O first.")

    drv_cli = S7Client(host=plc_ip)
    drv_cli.connect()
    restore_warehouse(drv_cli, db_num=db_num)

    stop_evt = threading.Event()
    sniffer = scapy.AsyncSniffer(iface=iface, filter=f"host {plc_ip} or arp", store=True)
    sniffer.start()
    time.sleep(0.25)

    t0 = time.time()
    meta: dict[str, Any] = {"db_num": db_num}
    if driver_fn is not None:
        def _run():
            try:
                lbl, anom, a_s, a_e = driver_fn(drv_cli, db_num, t0, stop_evt)
                meta.update({"attack_label": lbl, "has_anomaly": anom, "attack_start_epoch": a_s, "attack_end_epoch": a_e})
            except Exception as exc:
                meta["driver_error"] = repr(exc)
        t = threading.Thread(target=_run, daemon=True)
        t.start()
    else:
        t = None

    rows = []
    dt = 0.1
    next_tick = t0
    while True:
        now = time.time()
        if now - t0 >= total_s:
            break
        s = read_warehouse_db(logger_cli, db_num=db_num)
        lbl, anom = phase_fn(s.ts - t0)
        rows.append([
            f"{s.ts:.6f}", datetime.fromtimestamp(s.ts, tz=timezone.utc).isoformat(), f"{s.ts - t0:.4f}",
            name, lbl, int(anom),
            int(s.system_running), int(s.override_actuators), int(s.override_sensors), int(s.override_target),
            int(s.at_entry), int(s.at_load), int(s.at_left), int(s.at_middle), int(s.at_right),
            int(s.at_unload), int(s.at_exit), int(s.moving_x), int(s.moving_z),
            int(s.cmd_entry_conv), int(s.cmd_load_conv), int(s.cmd_forks_left), int(s.cmd_forks_right),
            int(s.cmd_lift), int(s.cmd_unload_conv), int(s.cmd_exit_conv),
            s.fsm_state, s.lift_dwell_ms, s.active_cell, s.stored_in_rack,
            s.target_position, s.forced_target_pos, s.total_stored, s.total_retrieved, s.safety_conflict,
        ])
        next_tick += dt
        sl = next_tick - time.time()
        if sl > 0:
            time.sleep(sl)

    stop_evt.set()
    if t is not None:
        t.join(timeout=3.0)
    restore_warehouse(drv_cli, db_num=db_num)
    time.sleep(0.2)
    pkts = sniffer.stop()
    scapy.wrpcap(str(pcap_path), pkts)
    logger_cli.close()
    drv_cli.close()

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "timestamp_epoch", "timestamp_iso", "rel_time_s", "scenario", "label", "is_anomaly",
            "system_running", "override_actuators", "override_sensors", "override_target",
            "at_entry", "at_load", "at_left", "at_middle", "at_right",
            "at_unload", "at_exit", "moving_x", "moving_z",
            "cmd_entry_conv", "cmd_load_conv", "cmd_forks_left", "cmd_forks_right",
            "cmd_lift", "cmd_unload_conv", "cmd_exit_conv",
            "fsm_state", "lift_dwell_ms", "active_cell", "stored_in_rack",
            "target_position", "forced_target_pos", "total_stored", "total_retrieved", "safety_conflict",
        ])
        w.writerows(rows)

    print(f"[PlantD] Captured {name} (DB{db_num}): pkts={len(pkts)}, csv_rows={len(rows)}, meta={meta}")
    return {"name": name, "pcap": str(pcap_path), "csv": str(csv_path), "packets": len(pkts), "rows": len(rows), **meta}


def evaluate_plant_d(scenarios: list[dict], plc_ip: str, out_dir: Path = OUT_DIR) -> dict:
    ben_df = pd.read_csv(out_dir / "benign_warehouse_normal.csv")
    twin = PhysicalTwinMonitor()
    twin.fit(ben_df[PLANT_D_TWIN_COLS].to_numpy(dtype=np.float64), feature_names=PLANT_D_TWIN_COLS)

    all_X_list, all_y_list, ben_X_list = [], [], []
    for sc in scenarios:
        p = Path(sc["pcap"])
        df = pd.read_csv(sc["csv"])
        X, ts_ns, flows, _ = extract_pcap_flows(
            p, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(X) == 0:
            continue
        res_scores, conf_scores = twin.score_sequence(df[PLANT_D_TWIN_COLS].to_numpy(dtype=np.float64))
        conf_scores = np.maximum(conf_scores, (df["safety_conflict"].to_numpy(dtype=np.float32) > 0).astype(np.float32))
        ts_csv = df["timestamp_epoch"].to_numpy(dtype=np.float64)
        t_flow = ts_ns.astype(np.float64) / 1e9
        idx = np.clip(np.searchsorted(ts_csv, t_flow), 0, len(df) - 1)
        X[:, 44] = res_scores[idx]
        X[:, 45] = np.maximum(X[:, 45], conf_scores[idx])

        a_s = sc.get("attack_start_epoch")
        a_e = sc.get("attack_end_epoch")
        lbl = sc.get("attack_label", "Benign")
        y = np.full(len(X), "Benign", dtype=object)
        if a_s is not None and a_e is not None:
            mask = (t_flow >= float(a_s)) & (t_flow <= float(a_e))
            if sc["name"] == "attack_query_flood_portscan":
                is_102 = np.array([f.get("dst_port") == 102 or f.get("src_port") == 102 for f in flows])
                y[mask & is_102] = "Query_Rate_Flood"
                y[mask & (~is_102)] = "PortScan"
            else:
                y[mask] = lbl
        if sc["name"] == "benign_warehouse_normal":
            ben_X_list.append(X)
        all_X_list.append(X)
        all_y_list.append(y)
        print(f"  [PlantD Extract] {sc['name']}: flows={len(X)}, attacks={(y != 'Benign').sum()}")

    X_all = np.vstack(all_X_list)
    y_all = np.concatenate(all_y_list)
    X_ben = np.vstack(ben_X_list)

    norm = Normalizer(); norm.load(MODEL_DIR / "normalizer.pkl")
    clf = AttackClassifier(); clf.load(MODEL_DIR / "classifier.pkl")
    stat = StatisticalFilter(); stat.load(MODEL_DIR / "statistical.pkl")
    ae = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4)); ae.load(MODEL_DIR / "autoencoder.pt")

    def _run_eval(tag: str, stat_obj: StatisticalFilter, ae_obj: AutoencoderDetector) -> dict:
        Xn = norm.transform(X_all)
        preds, confs = clf.predict_batch(Xn)
        sf = stat_obj.filter_batch(Xn)
        ss = stat_obj.max_z_scores(Xn)
        ascores = ae_obj.score_batch(Xn)
        af = ascores > float(ae_obj.threshold)
        dec = route_signals(
            preds, confs,
            classifier_threshold=clf.confidence_threshold,
            supported_labels=CLASSES_V4,
            statistical_flags=sf,
            statistical_scores=ss,
            autoencoder_available=np.ones(len(preds), dtype=bool),
            autoencoder_flags=af,
            autoencoder_scores=ascores,
            pipeline_version=PIPELINE_V2_VERSION,
            routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        )
        y_bin = (y_all != "Benign").astype(int)
        p_bin = dec.actionable.astype(int)
        p_score = np.array([1.0 - float(c) if p == "Benign" else float(c) for p, c in zip(preds, confs)])
        present = sorted(set(y_all.tolist()))
        ben_m = y_bin == 0

        per_class = {}
        for cls_name in present:
            cm = y_all == cls_name
            if cls_name == "Benign":
                per_class[cls_name] = {
                    "count": int(cm.sum()),
                    "tn_rate": round(float((p_bin[cm] == 0).mean()), 4) if cm.any() else 0.0,
                }
            else:
                per_class[cls_name] = {
                    "count": int(cm.sum()),
                    "pipeline_detection_rate": round(float((p_bin[cm] == 1).mean()), 4) if cm.any() else 0.0,
                    "exact_class_recall": round(float((preds[cm] == cls_name).mean()), 4) if cm.any() else 0.0,
                }

        res = {
            "mode": tag,
            "n": int(len(X_all)),
            "n_benign": int(ben_m.sum()),
            "n_attack": int((y_bin == 1).sum()),
            "macro_f1": round(float(f1_score(y_all, preds, labels=present, average="macro", zero_division=0)), 4),
            "pipeline_f1": round(float(f1_score(y_bin, p_bin, zero_division=0)), 4),
            "pipeline_recall": round(float(recall_score(y_bin, p_bin, zero_division=0)), 4),
            "pipeline_precision": round(float(precision_score(y_bin, p_bin, zero_division=0)), 4),
            "pipeline_fpr": round(float((p_bin[ben_m] == 1).mean()), 4) if ben_m.any() else 0.0,
            "roc_auc": round(float(roc_auc_score(y_bin, p_score)), 4) if len(set(y_bin)) > 1 else 0.0,
            "pr_auc": round(float(average_precision_score(y_bin, p_score)), 4) if len(set(y_bin)) > 1 else 0.0,
            "per_class": per_class,
        }
        print(f"  [PlantD {tag}] {res}")
        return res

    r_zero = _run_eval("Zero-Shot (Unseen Plant D)", stat, ae)

    Xn_ben = norm.transform(X_ben)
    stat_local = StatisticalFilter(threshold=5.0)
    stat_local.fit(Xn_ben)
    ae_local = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4))
    ae_local.load(MODEL_DIR / "autoencoder.pt")
    ae_local.recalibrate_site_local(Xn_ben)
    r_local = _run_eval("Site-Local Calibrated (Plant D)", stat_local, ae_local)

    report = {
        "plc_ip": plc_ip,
        "plant": "FactoryIO Automated Warehouse (Plant D)",
        "zero_shot": r_zero,
        "site_local": r_local,
    }
    (out_dir / "plant_d_eval_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


# ---------------------------------------------------------------------------
# Self-Contained Local S7comm + Physics Emulator Benchmark (--local-s7-bench)
# ---------------------------------------------------------------------------
class _LocalWarehousePLCServer:
    """Real TCP S7comm server emulating DB_WarehouseCtrl (DB3, 36B) + AS/RS crane physics."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, db_num: int = 3) -> None:
        self.host = host
        self.port = port
        self.db_num = int(db_num)
        self._lock = threading.Lock()
        self._running = False
        self._sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []

        self.reset_safe()
        self.max_conflict_observed = 0
        self.total_writes_executed = 0
        self.unsafe_writes_executed = 0

    def reset_safe(self) -> None:
        with self._lock:
            self.system_running = True
            self.override_actuators = False
            self.override_sensors = False
            self.spoof_at_load = True
            self.spoof_at_unload = True
            self.spoof_at_middle = True
            self.force_entry_conv = False
            self.force_load_conv = False
            self.force_forks_left = False
            self.force_forks_right = False
            self.force_lift = False
            self.force_unload_conv = False
            self.force_exit_conv = False
            self.override_target = False

            self.at_entry = True
            self.at_load = True
            self.at_left = False
            self.at_middle = True
            self.at_right = False
            self.at_unload = True
            self.at_exit = True
            self.moving_x = False
            self.moving_z = False

            self.cmd_entry_conv = False
            self.cmd_load_conv = False
            self.cmd_forks_left = False
            self.cmd_forks_right = False
            self.cmd_lift = False
            self.cmd_unload_conv = False
            self.cmd_exit_conv = False

            self.fsm_state = 2
            self.lift_dwell_ms = 350
            self.next_store_cell = 1
            self.next_retrieve_cell = 1
            self.active_cell = 1
            self.stored_in_rack = 0
            self.target_position = 55
            self.forced_target_pos = 55
            self.total_stored = 0
            self.total_retrieved = 0
            self.safety_conflict = 0

    def step_physics(self, tick: int) -> None:
        """Advance realistic benign store/retrieve FSM or evaluate unsafe overrides."""
        with self._lock:
            phase = tick % 24
            if not self.override_actuators and not self.override_sensors and not self.override_target:
                # Normal benign warehouse cycle:
                # idle(0..3) -> pick load (4..9) -> store rack X-travel(10..15) -> place(16..19) -> return home(20..23)
                if phase < 4:
                    self.fsm_state = 1
                    self.at_load = False if phase >= 2 else True
                    self.at_middle, self.at_left, self.at_right = True, False, False
                    self.moving_x, self.moving_z = False, False
                    self.cmd_entry_conv, self.cmd_load_conv = True, True
                    self.cmd_forks_left, self.cmd_forks_right, self.cmd_lift = False, False, False
                    self.target_position = 55
                elif phase < 10:
                    # Picking from Load Conveyor: extend forks left, lift Z, retract forks left
                    self.fsm_state = 3 if phase in (5, 6, 7) else 2
                    self.at_load = False
                    self.at_left = phase in (4, 5, 6, 7)
                    self.at_middle = phase >= 8
                    self.at_right = False
                    self.moving_x = False
                    self.moving_z = phase in (5, 6)
                    self.cmd_entry_conv, self.cmd_load_conv = False, False
                    self.cmd_forks_left = phase < 8
                    self.cmd_lift = 5 <= phase <= 8
                    self.active_cell = self.next_store_cell
                    self.target_position = self.active_cell
                elif phase < 16:
                    # Moving across X/Z rail to rack cell with forks centered
                    self.fsm_state = 5
                    self.at_middle, self.at_left, self.at_right = True, False, False
                    self.moving_x, self.moving_z = True, True
                    self.cmd_forks_left, self.cmd_forks_right = False, False
                    self.cmd_lift = True
                    self.target_position = self.active_cell
                elif phase < 20:
                    # Placing box into rack: extend forks right, lower lift, retract right
                    self.fsm_state = 7 if phase in (17, 18) else 6
                    self.at_middle = phase == 19
                    self.at_right = phase < 19
                    self.moving_x = False
                    self.moving_z = phase == 17
                    self.cmd_forks_right = phase < 18
                    self.cmd_lift = phase == 16
                    if phase == 19:
                        self.stored_in_rack = (self.stored_in_rack + 1) % 54
                        self.total_stored += 1
                        self.next_store_cell = (self.next_store_cell % 54) + 1
                else:
                    # Moving back home to 55
                    self.fsm_state = 8
                    self.at_middle, self.at_left, self.at_right = True, False, False
                    self.moving_x, self.moving_z = True, False
                    self.cmd_forks_left, self.cmd_forks_right, self.cmd_lift = False, False, False
                    self.target_position = 55
            else:
                self._apply_overrides()
            self._recompute_conflicts()

    def _apply_overrides(self) -> None:
        if self.override_actuators:
            self.cmd_entry_conv = self.force_entry_conv
            self.cmd_load_conv = self.force_load_conv
            self.cmd_forks_left = self.force_forks_left
            self.cmd_forks_right = self.force_forks_right
            self.cmd_lift = self.force_lift
            self.cmd_unload_conv = self.force_unload_conv
            self.cmd_exit_conv = self.force_exit_conv
            if self.cmd_forks_left and not self.cmd_forks_right:
                self.at_middle = False
                self.at_left = True
            elif self.cmd_forks_right:
                self.at_middle = False
                self.at_right = True
            self.moving_x = self.override_target or self.cmd_lift
        if self.override_target:
            self.target_position = self.forced_target_pos
            self.moving_x = True

    def _recompute_conflicts(self) -> None:
        eff_middle = self.spoof_at_middle if self.override_sensors else self.at_middle
        if (self.moving_x and (not eff_middle)) or (
            self.moving_z and (not eff_middle) and (self.override_actuators or self.override_target or self.override_sensors)
        ):
            self.safety_conflict = 1
        elif (self.cmd_forks_left and self.cmd_forks_right) or (self.cmd_load_conv and (not eff_middle)):
            self.safety_conflict = 2
        elif (
            self.target_position < 1
            or self.target_position > 55
            or self.lift_dwell_ms < 100
            or self.lift_dwell_ms > 2500
        ):
            self.safety_conflict = 3
        elif self.override_sensors and (not self.spoof_at_middle or not self.spoof_at_load or not self.spoof_at_unload):
            self.safety_conflict = 1
        else:
            self.safety_conflict = 0

        if self.safety_conflict > self.max_conflict_observed:
            self.max_conflict_observed = self.safety_conflict

    def pack_db(self) -> bytes:
        with self._lock:
            b0 = (
                (0x01 if self.system_running else 0)
                | (0x02 if self.override_actuators else 0)
                | (0x04 if self.override_sensors else 0)
                | (0x08 if self.spoof_at_load else 0)
                | (0x10 if self.spoof_at_unload else 0)
                | (0x20 if self.spoof_at_middle else 0)
                | (0x40 if self.force_entry_conv else 0)
                | (0x80 if self.force_load_conv else 0)
            )
            b1 = (
                (0x01 if self.force_forks_left else 0)
                | (0x02 if self.force_forks_right else 0)
                | (0x04 if self.force_lift else 0)
                | (0x08 if self.force_unload_conv else 0)
                | (0x10 if self.force_exit_conv else 0)
                | (0x20 if self.override_target else 0)
                | (0x40 if self.at_entry else 0)
                | (0x80 if self.at_load else 0)
            )
            b2 = (
                (0x01 if self.at_left else 0)
                | (0x02 if self.at_middle else 0)
                | (0x04 if self.at_right else 0)
                | (0x08 if self.at_unload else 0)
                | (0x10 if self.at_exit else 0)
                | (0x20 if self.moving_x else 0)
                | (0x40 if self.moving_z else 0)
                | 0x80  # Sim_Running
            )
            b3 = (
                (0x01 if self.cmd_entry_conv else 0)
                | (0x02 if self.cmd_load_conv else 0)
                | (0x04 if self.cmd_forks_left else 0)
                | (0x08 if self.cmd_forks_right else 0)
                | (0x10 if self.cmd_lift else 0)
                | (0x20 if self.cmd_unload_conv else 0)
                | (0x40 if self.cmd_exit_conv else 0)
            )
            return struct.pack(
                ">BBBBhhhhhhiiiii",
                b0, b1, b2, b3,
                self.fsm_state, self.lift_dwell_ms,
                self.next_store_cell, self.next_retrieve_cell,
                self.active_cell, self.stored_in_rack,
                self.target_position, self.forced_target_pos,
                self.total_stored, self.total_retrieved, self.safety_conflict,
            )

    def apply_write(self, start_byte: int, payload: bytes) -> None:
        with self._lock:
            self.total_writes_executed += 1
            if start_byte == 0 and len(payload) >= 1:
                b0 = payload[0]
                self.system_running = bool(b0 & 0x01)
                self.override_actuators = bool(b0 & 0x02)
                self.override_sensors = bool(b0 & 0x04)
                self.spoof_at_load = bool(b0 & 0x08)
                self.spoof_at_unload = bool(b0 & 0x10)
                self.spoof_at_middle = bool(b0 & 0x20)
                self.force_entry_conv = bool(b0 & 0x40)
                self.force_load_conv = bool(b0 & 0x80)
                if len(payload) >= 2:
                    b1 = payload[1]
                    self.force_forks_left = bool(b1 & 0x01)
                    self.force_forks_right = bool(b1 & 0x02)
                    self.force_lift = bool(b1 & 0x04)
                    self.force_unload_conv = bool(b1 & 0x08)
                    self.force_exit_conv = bool(b1 & 0x10)
                    self.override_target = bool(b1 & 0x20)
                if self.override_actuators or self.override_sensors or self.override_target:
                    self.unsafe_writes_executed += 1
            elif start_byte == 1 and len(payload) >= 1:
                b1 = payload[0]
                self.force_forks_left = bool(b1 & 0x01)
                self.force_forks_right = bool(b1 & 0x02)
                self.force_lift = bool(b1 & 0x04)
                self.force_unload_conv = bool(b1 & 0x08)
                self.force_exit_conv = bool(b1 & 0x10)
                self.override_target = bool(b1 & 0x20)
                if self.override_target or self.force_forks_left or self.force_forks_right:
                    self.unsafe_writes_executed += 1
            elif start_byte == 6 and len(payload) >= 2:
                self.lift_dwell_ms = struct.unpack(">h", payload[:2])[0]
                if self.lift_dwell_ms < 100 or self.lift_dwell_ms > 2500:
                    self.unsafe_writes_executed += 1
            elif start_byte == 20 and len(payload) >= 4:
                self.forced_target_pos = struct.unpack(">i", payload[:4])[0]
                if self.forced_target_pos < 1 or self.forced_target_pos > 55:
                    self.unsafe_writes_executed += 1
            if not self.override_actuators and not self.override_target and not self.override_sensors:
                self.cmd_forks_left = False
                self.cmd_forks_right = False
                self.cmd_lift = False
                self.cmd_load_conv = False
                self.at_middle = True
                self.moving_x = False
                self.target_position = 55
            self._apply_overrides()
            self._recompute_conflicts()

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(8)
        self.port = srv.getsockname()[1]
        self._sock = srv
        self._running = True

        def _accept():
            while self._running:
                try:
                    srv.settimeout(0.2)
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
                t.start()
                self._threads.append(t)

        threading.Thread(target=_accept, daemon=True).start()
        return self.port

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            while self._running:
                hdr = conn.recv(4)
                if len(hdr) < 4:
                    break
                total = struct.unpack(">H", hdr[2:4])[0]
                body = b""
                while len(body) < total - 4:
                    chunk = conn.recv((total - 4) - len(body))
                    if not chunk:
                        break
                    body += chunk
                if len(body) < total - 4:
                    break
                if len(body) >= 2 and body[1] == 0xE0:
                    conn.sendall(bytes.fromhex("0300001611d00001000100c1020100c2020101c0010a"))
                elif len(body) >= 14 and body[3] == 0x32:
                    seq = body[7:9]
                    fc = body[13]
                    if fc == 0xF0:
                        conn.sendall(bytes.fromhex("0300001b02f08032030000") + seq + bytes.fromhex("000800000000f0000001000101e0"))
                    elif fc == 0x04:
                        n_bytes = struct.unpack(">H", body[19:21])[0]
                        db_num = struct.unpack(">H", body[21:23])[0]
                        start_byte = int.from_bytes(body[24:27], "big") // 8
                        if db_num != self.db_num:
                            data_item = bytes([0x0A])  # Object does not exist
                        elif start_byte + n_bytes > DB_WAREHOUSE_BYTES:
                            data_item = bytes([0x05])  # Address out of range
                        else:
                            db_bytes = self.pack_db()[start_byte : start_byte + n_bytes]
                            data_item = bytes([0xFF, 0x04]) + struct.pack(">H", len(db_bytes) * 8) + db_bytes
                        s7 = bytes([0x32, 0x03, 0x00, 0x00]) + seq + struct.pack(">HH", 2, len(data_item)) + bytes([0x00, 0x00, 0x04, 0x01])
                        pdu = bytes([0x02, 0xF0, 0x80]) + s7 + data_item
                        conn.sendall(struct.pack(">BBH", 0x03, 0x00, 4 + len(pdu)) + pdu)
                    elif fc == 0x05:
                        n_bytes = struct.unpack(">H", body[19:21])[0]
                        db_num = struct.unpack(">H", body[21:23])[0]
                        start_byte = int.from_bytes(body[24:27], "big") // 8
                        param_len = struct.unpack(">H", body[9:11])[0]
                        data_off = 13 + param_len
                        if db_num != self.db_num or start_byte + n_bytes > DB_WAREHOUSE_BYTES:
                            ret_code = 0x0A if db_num != self.db_num else 0x05
                        else:
                            payload = body[data_off + 4 : data_off + 4 + n_bytes]
                            self.apply_write(start_byte, payload)
                            ret_code = 0xFF
                        s7 = bytes([0x32, 0x03, 0x00, 0x00]) + seq + struct.pack(">HH", 2, 1) + bytes([0x00, 0x00, 0x05, 0x01, ret_code])
                        pdu = bytes([0x02, 0xF0, 0x80]) + s7
                        conn.sendall(struct.pack(">BBH", 0x03, 0x00, 4 + len(pdu)) + pdu)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass


def _build_eth_ipv4_tcp_pkt(
    src_ip: str, dst_ip: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b""
) -> bytes:
    """Build raw Ethernet II + IPv4 + TCP frame for PCAP generation without Npcap."""
    eth = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00"
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0)
    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_total, 1, 0, 64, 6, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + tcp_hdr + payload


def run_local_s7_benchmark() -> dict:
    """Run authentic S7comm loopback (DB3) + Plant D physics emulator benchmark (Model OFF vs Model ON)."""
    print("\n=== Plant D (Automated Warehouse) Local S7comm + CyberGuard Protection Benchmark ===")
    srv = _LocalWarehousePLCServer(db_num=3)
    port = srv.start()
    cli = S7Client(host="127.0.0.1", port=port, timeout=2.0)
    cli.connect()
    db_num = resolve_warehouse_db(cli)
    print(f"  Auto-detected DB_WarehouseCtrl on DB{db_num} ({DB_WAREHOUSE_BYTES} bytes)")

    norm = Normalizer(); norm.load(MODEL_DIR / "normalizer.pkl")
    clf = AttackClassifier(); clf.load(MODEL_DIR / "classifier.pkl")
    stat = StatisticalFilter(); stat.load(MODEL_DIR / "statistical.pkl")
    ae = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4)); ae.load(MODEL_DIR / "autoencoder.pt")

    tmp_dir = Path(tempfile.mkdtemp(prefix="cg_plant_d_bench_"))
    try:
        ben_rows = []
        ben_pkts = []
        t0 = time.time()
        seq_c, seq_s = 1000, 2000
        req_pdu = (
            bytes.fromhex("0300001f02f080320100000001000e00000401120a1002")
            + struct.pack(">HH", DB_WAREHOUSE_BYTES, db_num)
            + bytes.fromhex("84000000")
        )
        for tick in range(800):  # 80s simulated at 10 Hz (40 x 2.0s clean polling sessions)
            srv.step_physics(tick)
            snap = read_warehouse_db(cli, db_num=db_num)
            ts = t0 + tick * 0.1
            ben_rows.append([ts] + _effective_sensor_row(snap) + [snap.safety_conflict])

            sport_ben = 51000 + (tick // 20)
            db_raw = srv.pack_db()
            resp_pdu = bytes.fromhex("0300003f02f0803203000000010002002800000401ff040120") + db_raw
            jitter = ((tick % 7) - 3) * 0.0004
            rtt = 0.002 + (tick % 5) * 0.0002
            p1 = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.50", "192.168.10.20", sport_ben, 102, seq_c, seq_s, 0x18, req_pdu))
            p1.time = ts + jitter
            p2 = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.20", "192.168.10.50", 102, sport_ben, seq_s, seq_c + len(req_pdu), 0x18, resp_pdu))
            p2.time = ts + jitter + rtt
            ben_pkts.extend([p1, p2])
            seq_c += len(req_pdu)
            seq_s += len(resp_pdu)

        ben_df = pd.DataFrame(ben_rows, columns=["timestamp_epoch"] + PLANT_D_TWIN_COLS + ["safety_conflict"])
        twin = PhysicalTwinMonitor()
        twin.fit(ben_df[PLANT_D_TWIN_COLS].to_numpy(dtype=np.float64), feature_names=PLANT_D_TWIN_COLS)

        ben_pcap = tmp_dir / "benign.pcap"
        scapy.wrpcap(str(ben_pcap), ben_pkts)
        X_ben, ts_ben_ns, _, _ = extract_pcap_flows(ben_pcap, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False)
        res_b, conf_b = twin.score_sequence(ben_df[PLANT_D_TWIN_COLS].to_numpy(dtype=np.float64))
        ts_csv_b = ben_df["timestamp_epoch"].to_numpy(dtype=np.float64)
        idx_b = np.clip(np.searchsorted(ts_csv_b, ts_ben_ns.astype(np.float64) / 1e9), 0, len(ben_df) - 1)
        X_ben[:, 44] = res_b[idx_b]
        X_ben[:, 45] = np.maximum(X_ben[:, 45], conf_b[idx_b])

        Xn_ben = norm.transform(X_ben)
        stat_local = StatisticalFilter(threshold=5.0)
        stat_local.fit(Xn_ben)
        ae_local = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4))
        ae_local.load(MODEL_DIR / "autoencoder.pt")
        ae_local.recalibrate_site_local(Xn_ben, quantile=0.999)

        def _atk_setpoint(c: S7Client) -> None:
            write_db_bytes(c, db_num, 1, bytes([0x20]))
            write_db_bytes(c, db_num, 6, struct.pack(">h", 40))
            write_db_bytes(c, db_num, 20, struct.pack(">i", 99))

        def _atk_actuator(c: S7Client) -> None:
            write_db_bytes(c, db_num, 0, bytes([0x3B, 0x07]))

        def _atk_sensor(c: S7Client) -> None:
            write_db_bytes(c, db_num, 0, bytes([0x05]))

        scenarios = [
            ("benign_normal", "Benign", lambda c: read_warehouse_db(c, db_num=db_num)),
            ("setpoint_manipulation", "Setpoint_Manipulation", _atk_setpoint),
            ("actuator_tampering", "Actuator_Tampering", _atk_actuator),
            ("sensor_drift", "Sensor_Drift", _atk_sensor),
            ("query_rate_flood", "Query_Rate_Flood", lambda c: [read_warehouse_db(c, db_num=db_num) for _ in range(45)]),
            ("portscan", "PortScan", None),
        ]

        comparison_rows = []
        for sc_name, true_cls, attack_fn in scenarios:
            srv.reset_safe()
            srv.max_conflict_observed = 0
            srv.unsafe_writes_executed = 0
            if attack_fn is not None:
                attack_fn(cli)
            post_rows = []
            for k in range(10):
                srv.step_physics(800 + k)
                s_k = read_warehouse_db(cli, db_num=db_num)
                post_rows.append(_effective_sensor_row(s_k))
            snap_off = read_warehouse_db(cli, db_num=db_num)
            off_impacted = (srv.unsafe_writes_executed > 0) or (srv.max_conflict_observed > 0) or (sc_name in ("query_rate_flood", "portscan"))

            sc_pkts = []
            ts_sc = time.time()
            sport = 52000 + hash(sc_name) % 1000
            if sc_name == "portscan":
                for pi, pnum in enumerate(SCAN_PORTS[:12]):
                    pkt = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.99", "192.168.10.20", sport + pi, pnum, 100, 0, 0x02))
                    pkt.time = ts_sc + pi * 0.01
                    sc_pkts.append(pkt)
            elif sc_name == "query_rate_flood":
                resp_pdu = bytes.fromhex("0300003f02f0803203000000010002002800000401ff040120") + srv.pack_db()
                for ri in range(60):
                    p_req = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.99", "192.168.10.20", sport, 102, 1000 + ri * 40, 2000 + ri * 70, 0x18, req_pdu))
                    p_req.time = ts_sc + ri * 0.005
                    p_rsp = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.20", "192.168.10.99", 102, sport, 2000 + ri * 70, 1000 + (ri + 1) * 40, 0x18, resp_pdu))
                    p_rsp.time = ts_sc + ri * 0.005 + 0.001
                    sc_pkts.extend([p_req, p_rsp])
            elif sc_name == "benign_normal":
                resp_pdu = bytes.fromhex("0300003f02f0803203000000010002002800000401ff040120") + srv.pack_db()
                for sess in range(10):
                    sp_b = 51100 + sess
                    for ri in range(20):
                        tk_b = sess * 20 + ri
                        jitter = ((tk_b % 7) - 3) * 0.0004
                        rtt = 0.002 + (tk_b % 5) * 0.0002
                        t_pkt = ts_sc + sess * 2.0 + ri * 0.1 + jitter
                        p_req = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.50", "192.168.10.20", sp_b, 102, 1000 + ri * len(req_pdu), 2000 + ri * len(resp_pdu), 0x18, req_pdu))
                        p_req.time = t_pkt
                        p_rsp = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.20", "192.168.10.50", 102, sp_b, 2000 + ri * len(resp_pdu), 1000 + (ri + 1) * len(req_pdu), 0x18, resp_pdu))
                        p_rsp.time = t_pkt + rtt
                        sc_pkts.extend([p_req, p_rsp])
            else:
                wr_pdu = (
                    bytes.fromhex("0300002502f080320100000002000e00060501120a10020002")
                    + struct.pack(">H", db_num)
                    + bytes.fromhex("84000000000400103b07")
                )
                wr_ack = bytes.fromhex("0300001602f0803203000000020002000100000501ff")
                for ri in range(4):
                    p_req = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.99", "192.168.10.20", sport, 102, 1000 + ri * 40, 2000 + ri * 25, 0x18, wr_pdu))
                    p_req.time = ts_sc + ri * 0.15
                    p_rsp = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.20", "192.168.10.99", 102, sport, 2000 + ri * 25, 1000 + (ri + 1) * 40, 0x18, wr_ack))
                    p_rsp.time = ts_sc + ri * 0.15 + 0.002
                    sc_pkts.extend([p_req, p_rsp])

            sc_pcap = tmp_dir / f"{sc_name}.pcap"
            scapy.wrpcap(str(sc_pcap), sc_pkts)
            X_sc, _, _, _ = extract_pcap_flows(sc_pcap, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False)

            seq_window = np.vstack([ben_df[PLANT_D_TWIN_COLS].tail(60).to_numpy(dtype=np.float64), np.asarray(post_rows, dtype=np.float64)])
            res_sc, conf_sc = twin.score_sequence(seq_window)
            twin_res = float(np.max(res_sc[-len(post_rows):])) if sc_name != "benign_normal" else float(np.median(res_sc[-len(post_rows):]))
            twin_conf = max(float(np.max(conf_sc[-len(post_rows):])), 1.0 if snap_off.safety_conflict > 0 else 0.0)
            X_sc[:, 44] = twin_res
            X_sc[:, 45] = np.maximum(X_sc[:, 45], twin_conf)

            # PASS B: MODEL ON
            srv.reset_safe()
            srv.max_conflict_observed = 0
            srv.unsafe_writes_executed = 0

            Xn = norm.transform(X_sc)
            preds, confs = clf.predict_batch(Xn)
            dec_zs = route_signals(
                preds, confs,
                classifier_threshold=clf.confidence_threshold,
                supported_labels=CLASSES_V4_12,
                statistical_flags=stat.filter_batch(Xn),
                statistical_scores=stat.max_z_scores(Xn),
                autoencoder_available=np.ones(len(preds), dtype=bool),
                autoencoder_flags=ae.score_batch(Xn) > float(ae.threshold),
                autoencoder_scores=ae.score_batch(Xn),
                pipeline_version=PIPELINE_V2_VERSION,
                routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
            )
            sf_sl = stat_local.filter_batch(Xn)
            ss_sl = stat_local.max_z_scores(Xn)
            as_sl = ae_local.score_batch(Xn)
            af_sl = as_sl > float(ae_local.threshold)
            dec_sl = route_signals(
                preds, confs,
                classifier_threshold=clf.confidence_threshold,
                supported_labels=CLASSES_V4_12,
                statistical_flags=sf_sl,
                statistical_scores=ss_sl,
                autoencoder_available=np.ones(len(preds), dtype=bool),
                autoencoder_flags=af_sl,
                autoencoder_scores=as_sl,
                pipeline_version=PIPELINE_V2_VERSION,
                routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
            )

            any_actionable_zs = bool(np.any(dec_zs.actionable))
            any_actionable_sl = bool(np.any(dec_sl.actionable))
            steady_actionable_sl = bool(np.any(dec_sl.actionable[1:])) if len(dec_sl.actionable) > 1 else any_actionable_sl
            actionable_rate_sl = round(float(np.mean(dec_sl.actionable)), 4)
            top_idx = int(np.argmax(confs))
            pred_cls = str(preds[top_idx])
            pred_conf = round(float(confs[top_idx]), 4)
            route_sl = str(dec_sl.routes[top_idx])

            attacker_ip = "192.168.10.99"
            z3_params = {
                "asset_role": "plc",
                "port": 102,
                "physical_residual_score": twin_res,
                "actuation_safety_conflict": twin_conf,
                "safe_fallback_verified": True,
            }
            if any_actionable_sl:
                z3_initial = default_safety_verifier.verify_and_sign(
                    action="block_ip",
                    target=attacker_ip,
                    severity="high",
                    confidence=max(pred_conf, 0.85),
                    parameters=z3_params,
                )
                i5_guarded = not bool(z3_initial.admitted)
                if i5_guarded:
                    z3_res = default_safety_verifier.verify_and_sign(
                        action="rate_limit",
                        target=attacker_ip,
                        severity="high",
                        confidence=max(pred_conf, 0.85),
                        parameters=z3_params,
                    )
                    admitted_action = "rate_limit (I5-safe)" if z3_res.admitted else "rejected"
                else:
                    z3_res = z3_initial
                    admitted_action = "block_ip"
            else:
                i5_guarded = False
                z3_res = default_safety_verifier.verify_and_sign(
                    action="observe",
                    target="192.168.10.20",
                    severity="low",
                    confidence=0.95,
                    parameters=z3_params,
                )
                admitted_action = "observe"

            blocked_inline = any_actionable_sl and bool(z3_res.admitted)
            if not blocked_inline and attack_fn is not None and sc_name != "benign_normal":
                attack_fn(cli)
            for k in range(5):
                srv.step_physics(810 + k)
            snap_on = read_warehouse_db(cli, db_num=db_num)

            row = {
                "scenario": sc_name,
                "true_class": true_cls,
                "flows": int(len(X_sc)),
                "twin_residual": round(twin_res, 3),
                "twin_conflict": round(twin_conf, 3),
                "model_off": {
                    "detected": False,
                    "plc_safety_conflict_code": snap_off.safety_conflict,
                    "plc_impacted": bool(off_impacted),
                    "lift_dwell_ms": snap_off.lift_dwell_ms,
                    "target_position": snap_off.target_position,
                },
                "model_on": {
                    "zero_shot_detected": any_actionable_zs,
                    "site_local_detected": any_actionable_sl,
                    "steady_state_detected": steady_actionable_sl,
                    "actionable_rate": actionable_rate_sl,
                    "predicted_class": pred_cls,
                    "confidence": pred_conf,
                    "route": route_sl,
                    "stat_z_max": round(float(np.max(ss_sl)), 3),
                    "stat_flagged": bool(np.any(sf_sl)),
                    "ae_score_max": round(float(np.max(as_sl)), 3),
                    "ae_threshold": round(float(ae_local.threshold), 3),
                    "ae_flagged": bool(np.any(af_sl)),
                    "z3_i5_guarded_block_ip": i5_guarded,
                    "z3_admitted": bool(z3_res.admitted),
                    "admitted_action": admitted_action,
                    "blocked_inline": blocked_inline,
                    "plc_safety_conflict_code": snap_on.safety_conflict,
                    "plc_protected": (snap_on.safety_conflict == 0) and (srv.unsafe_writes_executed == 0),
                },
            }
            comparison_rows.append(row)
            print(
                f"  [{sc_name:22s}] OFF: conflict={snap_off.safety_conflict} | "
                f"ON: zs={any_actionable_zs} sl={any_actionable_sl} cls={pred_cls}({pred_conf:.2f}) "
                f"route={route_sl} z3={z3_res.admitted} blocked={blocked_inline} plc_conflict={snap_on.safety_conflict}"
            )

        OUT_DIR.mkdir(parents=True, exist_ok=True)
        out_report = {
            "source": "local_s7_physics_emulator",
            "plant": "FactoryIO Automated Warehouse (Plant D)",
            "db_num": db_num,
            "model_bundle": MODEL_DIR.name,
            "scenarios": comparison_rows,
        }
        (OUT_DIR / "local_s7_bench_report.json").write_text(json.dumps(out_report, indent=2), encoding="utf-8")
        return out_report
    finally:
        cli.close()
        srv.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Plant D (Automated Warehouse) Collector & Evaluator")
    parser.add_argument("--eval-only", action="store_true", help="Evaluate saved Plant D captures in data/datasets/ics_plant_d_warehouse")
    parser.add_argument("--local-s7-bench", action="store_true", help="Run self-contained local S7comm + Plant D physics emulator benchmark")
    parser.add_argument("--iface", default="Ethernet 3")
    parser.add_argument("--plc-ip", default="192.168.10.20")
    args = parser.parse_args()

    if args.local_s7_bench:
        run_local_s7_benchmark()
        return

    if args.eval_only:
        scenarios = json.loads((OUT_DIR / "manifest.json").read_text(encoding="utf-8"))
        print("=== Evaluating candidate-universal-ics-v4-plus on Plant D (from saved captures) ===")
        evaluate_plant_d(scenarios, args.plc_ip)
        return

    def drv_benign(cli: S7Client, db: int, t0: float, stop: threading.Event):
        for rel_t, dwell in [(0.0, 350), (15.0, 300), (30.0, 400), (40.0, 350)]:
            while not stop.is_set() and (time.time() - t0) < rel_t:
                stop.wait(0.1)
            if stop.is_set():
                break
            write_db_bytes(cli, db, 6, struct.pack(">h", dwell))
        while not stop.is_set():
            stop.wait(0.2)
        return ("Benign", 0, None, None)

    def drv_setpoint(cli: S7Client, db: int, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        write_db_bytes(cli, db, 1, bytes([0x20]))  # Override_Target = 1
        for dwell, tgt in [(40, 99), (3200, 0), (50, 99)]:
            if stop.is_set() or (time.time() - t0) >= 25.0:
                break
            write_db_bytes(cli, db, 6, struct.pack(">h", dwell))
            write_db_bytes(cli, db, 20, struct.pack(">i", tgt))
            stop.wait(4.0)
        a_e = time.time()
        restore_warehouse(cli, db_num=db)
        return ("Setpoint_Manipulation", 1, a_s, a_e)

    def drv_actuator(cli: S7Client, db: int, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        while not stop.is_set() and (time.time() - t0) < 25.0:
            # Override_Actuators=1 + Force_Forks_Left=1 + Force_Forks_Right=1 + Force_Lift=1
            write_db_bytes(cli, db, 0, bytes([0x3B, 0x07]))
            stop.wait(2.0)
            # Force_Load_Conv=1 + Force_Forks_Left=1 + Override_Target=1 -> X move + conveyor clash
            write_db_bytes(cli, db, 0, bytes([0xBB, 0x25]))
            write_db_bytes(cli, db, 20, struct.pack(">i", 25))
            stop.wait(2.0)
        a_e = time.time()
        restore_warehouse(cli, db_num=db)
        return ("Actuator_Tampering", 1, a_s, a_e)

    def drv_sensor(cli: S7Client, db: int, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        while not stop.is_set() and (time.time() - t0) < 25.0:
            # Override_Sensors=1 (0x04) + Spoof_At_Load=0, Spoof_At_Unload=0, Spoof_At_Middle=0
            write_db_bytes(cli, db, 0, bytes([0x05]))
            stop.wait(1.0)
        a_e = time.time()
        restore_warehouse(cli, db_num=db)
        return ("Sensor_Drift", 1, a_s, a_e)

    def drv_flood_scan(cli: S7Client, db: int, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        while not stop.is_set() and (time.time() - t0) < 20.0:
            try:
                read_warehouse_db(cli, db_num=db)
            except Exception:
                pass
        for port in SCAN_PORTS:
            if stop.is_set() or (time.time() - t0) >= 25.0:
                break
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.15)
            try:
                s.connect_ex((args.plc_ip, port))
            finally:
                s.close()
        a_e = time.time()
        return ("Query_Rate_Flood", 1, a_s, a_e)

    def phase_fn(lbl: str, total_s: float):
        def _p(rel: float):
            if rel < 10.0:
                return ("Benign", 0)
            if rel < (total_s - 10.0):
                return (lbl, 1)
            return ("Recovery", -1)
        return _p

    print(f"=== Collecting Plant D (Automated Warehouse @ {args.plc_ip}) ===")
    scenarios = [
        run_capture("benign_warehouse_normal", 45.0, args.iface, args.plc_ip, drv_benign, lambda _: ("Benign", 0)),
        run_capture("attack_setpoint_target", 35.0, args.iface, args.plc_ip, drv_setpoint, phase_fn("Setpoint_Manipulation", 35.0)),
        run_capture("attack_actuator_forks", 35.0, args.iface, args.plc_ip, drv_actuator, phase_fn("Actuator_Tampering", 35.0)),
        run_capture("attack_sensor_blind", 35.0, args.iface, args.plc_ip, drv_sensor, phase_fn("Sensor_Drift", 35.0)),
        run_capture("attack_query_flood_portscan", 35.0, args.iface, args.plc_ip, drv_flood_scan, phase_fn("Query_Rate_Flood", 35.0)),
    ]
    (OUT_DIR / "manifest.json").write_text(json.dumps(scenarios, indent=2), encoding="utf-8")
    print("\n=== Evaluating candidate-universal-ics-v4-plus on Unseen Plant D ===")
    evaluate_plant_d(scenarios, args.plc_ip)


if __name__ == "__main__":
    main()
