"""Plant B (Pick & Place, S7-1500 @ 192.168.10.20) Synchronized Collector & Cross-Plant Evaluator.

Captures synchronized S7comm PCAPs + 10 Hz DB_PickPlaceCtrl telemetry for:
  1. benign_pickplace_normal (45s)
  2. attack_setpoint_minwait (35s -> Setpoint_Manipulation)
  3. attack_actuator_tampering (35s -> Actuator_Tampering)
  4. attack_sensor_spoof (35s -> Sensor_Drift)
  5. attack_query_flood_portscan (35s -> Query_Rate_Flood & PortScan)

Then extracts 46-feature (`FEATURE_NAMES_V4`) flows + Plant-B PhysicalTwinMonitor
and evaluates `candidate-universal-ics-v4-plus` both Zero-Shot and Site-Local
Recalibrated (calibrated strictly on benign_pickplace_normal).
"""
from __future__ import annotations

import argparse
import csv
import json
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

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
from backend.safety.physical_twin import PhysicalTwinMonitor
from scripts.collect_ics_dataset import S7Client
from scripts.collect_plant_d_warehouse import read_db_bytes, write_db_bytes

DB_PICKPLACE_BYTES = 20
_PICKPLACE_CANDIDATE_DBS = (1, 3, 2, 4, 5, 6)

OUT_DIR = BASE_DIR / "data" / "datasets" / "ics_plant_b_pickplace"
MODEL_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-universal-ics-v4-plus"
CLASSES_V4 = [
    "Actuator_Tampering", "Benign", "Bot", "DDoS", "DoS",
    "Infiltration", "PortScan", "Query_Rate_Flood", "Sensor_Drift", "Setpoint_Manipulation",
]

SCAN_PORTS = [21, 22, 23, 53, 80, 102, 135, 139, 443, 445, 502, 1883, 3389, 4840, 20000, 44818]


@dataclass
class PickPlaceSnap:
    ts: float
    system_running: bool
    override_actuators: bool
    override_sensors: bool
    sensor_entry: bool
    sensor_exit: bool
    sensor_mov_x: bool
    sensor_mov_z: bool
    sensor_detected: bool
    cmd_entry_conv: bool
    cmd_exit_conv: bool
    cmd_move_x: bool
    cmd_move_z: bool
    cmd_grab: bool
    step: int
    min_wait_ms: int
    part_count: int
    cycle_elapsed_ms: int
    safety_conflict: int
    db_num: int = 1


def unpack_pickplace_db(raw: bytes, ts: float | None = None, db_num: int = 1) -> PickPlaceSnap:
    """Decode 20-byte non-optimized ``DB_PickPlaceCtrl`` payload."""
    if len(raw) < DB_PICKPLACE_BYTES:
        raise ValueError(f"Expected >= {DB_PICKPLACE_BYTES} bytes for DB_PickPlaceCtrl, got {len(raw)}")
    b0, b1, b2, _, step, min_w, cnt, cyc, conf = struct.unpack(">BBBBhhiii", raw[:DB_PICKPLACE_BYTES])
    return PickPlaceSnap(
        ts=float(ts if ts is not None else time.time()),
        system_running=bool(b0 & 0x01),
        override_actuators=bool(b0 & 0x02),
        override_sensors=bool(b0 & 0x04),
        sensor_entry=bool(b1 & 0x04),
        sensor_exit=bool(b1 & 0x08),
        sensor_mov_x=bool(b1 & 0x10),
        sensor_mov_z=bool(b1 & 0x20),
        sensor_detected=bool(b1 & 0x40),
        cmd_entry_conv=bool(b1 & 0x80),
        cmd_exit_conv=bool(b2 & 0x01),
        cmd_move_x=bool(b2 & 0x02),
        cmd_move_z=bool(b2 & 0x04),
        cmd_grab=bool(b2 & 0x08),
        step=int(step),
        min_wait_ms=int(min_w),
        part_count=int(cnt),
        cycle_elapsed_ms=int(cyc),
        safety_conflict=int(conf),
        db_num=int(db_num),
    )


def resolve_pickplace_db(
    cli: S7Client, candidates: tuple[int, ...] = _PICKPLACE_CANDIDATE_DBS
) -> int:
    """Auto-detect which DB number hosts the 20-byte ``DB_PickPlaceCtrl`` block."""
    cached = getattr(cli, "_pickplace_db_num", None)
    if isinstance(cached, int):
        return cached
    fallback_db: int | None = None
    for db in candidates:
        ret20, raw20 = read_db_bytes(cli, db, DB_PICKPLACE_BYTES)
        if ret20 != 0xFF or len(raw20) < DB_PICKPLACE_BYTES:
            continue
        ret21, _ = read_db_bytes(cli, db, DB_PICKPLACE_BYTES + 1)
        if ret21 != 0xFF:
            setattr(cli, "_pickplace_db_num", db)
            return db
        if fallback_db is None:
            fallback_db = db
    if fallback_db is not None:
        setattr(cli, "_pickplace_db_num", fallback_db)
        return fallback_db
    raise RuntimeError("Could not locate 20-byte DB_PickPlaceCtrl on PLC (checked DBs 1,3,2,4,5,6)")


def read_pickplace_db(cli: S7Client, db_num: int | None = None) -> PickPlaceSnap:
    """Read 20 bytes from Plant B (``DB_PickPlaceCtrl``) over S7comm."""
    db = resolve_pickplace_db(cli) if db_num is None else int(db_num)
    ret, raw = read_db_bytes(cli, db, DB_PICKPLACE_BYTES)
    if ret != 0xFF or len(raw) < DB_PICKPLACE_BYTES:
        raise RuntimeError(f"S7 Read DB{db} failed (code={ret:#x}, len={len(raw)})")
    return unpack_pickplace_db(raw, ts=time.time(), db_num=db)


def read_pickplace_db1(cli: S7Client) -> PickPlaceSnap:
    """Read ``DB_PickPlaceCtrl`` using DB auto-detection (backward-compatible alias)."""
    return read_pickplace_db(cli)


def restore_pickplace(cli: S7Client, db_num: int | None = None) -> int:
    db = resolve_pickplace_db(cli) if db_num is None else int(db_num)
    write_db_bytes(cli, db, 0, bytes([0x01, 0x00]))  # System_Running=1, overrides=0
    write_db_bytes(cli, db, 6, struct.pack(">h", 450))
    return db


def run_capture(
    name: str,
    total_s: float,
    iface: str,
    plc_ip: str,
    driver_fn,
    phase_fn,
) -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pcap_path = OUT_DIR / f"{name}.pcap"
    csv_path = OUT_DIR / f"{name}.csv"

    logger_cli = S7Client(host=plc_ip)
    logger_cli.connect()
    snap0 = read_pickplace_db1(logger_cli)
    if not snap0.system_running:
        raise RuntimeError("Plant B System_Running is FALSE!")

    drv_cli = S7Client(host=plc_ip)
    drv_cli.connect()
    restore_pickplace(drv_cli)

    stop_evt = threading.Event()
    sniffer = scapy.AsyncSniffer(iface=iface, filter=f"host {plc_ip} or arp", store=True)
    sniffer.start()
    time.sleep(0.25)

    t0 = time.time()
    meta: dict = {}
    if driver_fn is not None:
        def _run():
            try:
                lbl, anom, a_s, a_e = driver_fn(drv_cli, t0, stop_evt)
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
        s = read_pickplace_db1(logger_cli)
        lbl, anom = phase_fn(s.ts - t0)
        rows.append([
            f"{s.ts:.6f}", datetime.fromtimestamp(s.ts, tz=timezone.utc).isoformat(), f"{s.ts - t0:.4f}",
            name, lbl, int(anom),
            int(s.system_running), int(s.override_actuators), int(s.override_sensors),
            int(s.sensor_entry), int(s.sensor_exit), int(s.sensor_mov_x), int(s.sensor_mov_z), int(s.sensor_detected),
            int(s.cmd_entry_conv), int(s.cmd_exit_conv), int(s.cmd_move_x), int(s.cmd_move_z), int(s.cmd_grab),
            s.step, s.min_wait_ms, s.part_count, s.cycle_elapsed_ms, s.safety_conflict,
        ])
        next_tick += dt
        sl = next_tick - time.time()
        if sl > 0:
            time.sleep(sl)

    stop_evt.set()
    if t is not None:
        t.join(timeout=3.0)
    restore_pickplace(drv_cli)
    time.sleep(0.2)
    pkts = sniffer.stop()
    scapy.wrpcap(str(pcap_path), pkts)
    logger_cli.close()
    drv_cli.close()

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "timestamp_epoch", "timestamp_iso", "rel_time_s", "scenario", "label", "is_anomaly",
            "system_running", "override_actuators", "override_sensors",
            "sensor_entry", "sensor_exit", "sensor_mov_x", "sensor_mov_z", "sensor_detected",
            "cmd_entry_conv", "cmd_exit_conv", "cmd_move_x", "cmd_move_z", "cmd_grab",
            "step", "min_wait_ms", "part_count", "cycle_elapsed_ms", "safety_conflict",
        ])
        w.writerows(rows)

    print(f"[PlantB] Captured {name}: pkts={len(pkts)}, csv_rows={len(rows)}, meta={meta}")
    return {"name": name, "pcap": str(pcap_path), "csv": str(csv_path), "packets": len(pkts), "rows": len(rows), **meta}


def evaluate_plant_b(scenarios: list[dict], plc_ip: str):
    # 1. Fit Plant-B PhysicalTwinMonitor strictly on benign_pickplace_normal.csv
    ben_df = pd.read_csv(OUT_DIR / "benign_pickplace_normal.csv")
    twin_cols = [
        "step", "cycle_elapsed_ms", "min_wait_ms",
        "cmd_entry_conv", "cmd_exit_conv", "cmd_move_x", "cmd_move_z", "cmd_grab",
    ]
    twin = PhysicalTwinMonitor()
    twin.fit(ben_df[twin_cols].to_numpy(dtype=np.float64), feature_names=twin_cols)

    # 2. Extract 46-feature flows + fuse Plant-B PhysicalTwinMonitor scores
    all_X_list, all_y_list = [], []
    ben_X_list = []

    for sc in scenarios:
        p = Path(sc["pcap"])
        df = pd.read_csv(sc["csv"])
        X, ts_ns, flows, _ = extract_pcap_flows(
            p, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(X) == 0:
            continue
        res_scores, conf_scores = twin.score_sequence(df[twin_cols].to_numpy(dtype=np.float64))
        conf_scores = np.maximum(conf_scores, (df["safety_conflict"].to_numpy(dtype=np.float32) > 0).astype(np.float32))
        ts_csv = df["timestamp_epoch"].to_numpy(dtype=np.float64)

        # Align each flow timestamp to nearest CSV telemetry sample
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
                # PortScan flows hit non-102 ports; flood hits 102
                is_102 = np.array([f.get("dst_port") == 102 or f.get("src_port") == 102 for f in flows])
                y[mask & is_102] = "Query_Rate_Flood"
                y[mask & (~is_102)] = "PortScan"
            else:
                y[mask] = lbl
        if sc["name"] == "benign_pickplace_normal":
            ben_X_list.append(X)
        all_X_list.append(X)
        all_y_list.append(y)
        print(f"  [PlantB Extract] {sc['name']}: flows={len(X)}, attacks={(y!='Benign').sum()}")

    X_all = np.vstack(all_X_list)
    y_all = np.concatenate(all_y_list)
    X_ben = np.vstack(ben_X_list)

    # 3. Evaluate candidate-universal-ics-v4-plus Zero-Shot vs Site-Local Recalibrated
    norm = Normalizer(); norm.load(MODEL_DIR / "normalizer.pkl")
    clf = AttackClassifier(); clf.load(MODEL_DIR / "classifier.pkl")
    stat = StatisticalFilter(); stat.load(MODEL_DIR / "statistical.pkl")
    ae = AutoencoderDetector(n_features=46); ae.load(MODEL_DIR / "autoencoder.pt")

    def _run_eval(tag: str, stat_obj: StatisticalFilter, ae_obj: AutoencoderDetector):
        Xn = norm.transform(X_all)
        preds, confs = clf.predict_batch(Xn)
        sf = stat_obj.filter_batch(Xn)
        ss = stat_obj.max_z_scores(Xn)
        ascores = ae_obj.score_batch(Xn)
        af = ascores > float(ae_obj.threshold)
        dec = route_signals(
            preds, confs, classifier_threshold=clf.confidence_threshold,
            supported_labels=CLASSES_V4, statistical_flags=sf, statistical_scores=ss,
            autoencoder_available=np.ones(len(preds), dtype=bool),
            autoencoder_flags=af, autoencoder_scores=ascores,
            pipeline_version=PIPELINE_V2_VERSION, routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        )
        y_bin = (y_all != "Benign").astype(int)
        p_bin = dec.actionable.astype(int)
        p_score = np.array([1.0 - float(c) if p == "Benign" else float(c) for p, c in zip(preds, confs)])
        present = sorted(set(y_all.tolist()))
        ben_m = y_bin == 0
        res = {
            "mode": tag,
            "n": int(len(X_all)),
            "n_benign": int(ben_m.sum()),
            "n_attack": int((y_bin == 1).sum()),
            "macro_f1": round(float(f1_score(y_all, preds, labels=present, average="macro", zero_division=0)), 4),
            "pipeline_f1": round(float(f1_score(y_bin, p_bin, zero_division=0)), 4),
            "pipeline_recall": round(float(recall_score(y_bin, p_bin, zero_division=0)), 4),
            "pipeline_precision": round(float(precision_score(y_bin, p_bin, zero_division=0)), 4),
            "pipeline_fpr": round(float((p_bin[ben_m] == 1).mean()), 4),
            "roc_auc": round(float(roc_auc_score(y_bin, p_score)), 4),
            "pr_auc": round(float(average_precision_score(y_bin, p_score)), 4),
        }
        print(f"  [PlantB {tag}] {res}")
        return res

    r_zero = _run_eval("Zero-Shot (Unseen Plant B)", stat, ae)

    # Site-local recalibration using ONLY benign_pickplace_normal flows
    Xn_ben = norm.transform(X_ben)
    stat_local = StatisticalFilter(threshold=5.0)
    stat_local.fit(Xn_ben)
    ae_local = AutoencoderDetector(n_features=46); ae_local.load(MODEL_DIR / "autoencoder.pt")
    ae_local.recalibrate_site_local(Xn_ben)
    r_local = _run_eval("Site-Local Calibrated (Plant B)", stat_local, ae_local)

    report = {"plc_ip": plc_ip, "plant": "FactoryIO Pick & Place (Basic)", "zero_shot": r_zero, "site_local": r_local}
    (OUT_DIR / "plant_b_eval_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--eval-only", action="store_true")
    args = parser.parse_args()
    iface = "Ethernet 3"
    plc_ip = "192.168.10.20"
    if args.eval_only:
        scenarios = json.loads((OUT_DIR / "manifest.json").read_text(encoding="utf-8"))
        print("=== Evaluating candidate-universal-ics-v4-plus on Unseen Plant B (from saved captures) ===")
        evaluate_plant_b(scenarios, plc_ip)
        return

    def drv_benign(cli: S7Client, t0: float, stop: threading.Event):
        for rel_t, w in [(0.0, 450), (15.0, 350), (30.0, 550), (40.0, 450)]:
            while not stop.is_set() and (time.time() - t0) < rel_t:
                stop.wait(0.1)
            if stop.is_set():
                break
            cli.write_db1_bytes(6, struct.pack(">h", w))
        while not stop.is_set():
            stop.wait(0.2)
        return ("Benign", 0, None, None)

    def drv_setpoint(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        for w in [100, 4000, 100, 3500]:
            if stop.is_set() or (time.time() - t0) >= 25.0:
                break
            cli.write_db1_bytes(6, struct.pack(">h", w))
            stop.wait(3.5)
        a_e = time.time()
        restore_pickplace(cli)
        return ("Setpoint_Manipulation", 1, a_s, a_e)

    def drv_actuator(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        # Override_Actuators=1 + Force_Move_X=1 (byte0=0x83), Force_Move_Z=1 & Force_Grab=0 (byte1=0x01)
        while not stop.is_set() and (time.time() - t0) < 25.0:
            cli.write_db1_bytes(0, bytes([0x83, 0x01]))
            stop.wait(2.0)
            cli.write_db1_bytes(0, bytes([0x43, 0x00]))
            stop.wait(2.0)
        a_e = time.time()
        restore_pickplace(cli)
        return ("Actuator_Tampering", 1, a_s, a_e)

    def drv_sensor(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        # Override_Sensors=1 (0x04) + Spoof_Item_Entry=1 (0x08), Spoof_Item_Detected=0 -> byte0=0x0D
        while not stop.is_set() and (time.time() - t0) < 25.0:
            cli.write_db1_bytes(0, bytes([0x0D]))
            stop.wait(1.0)
        a_e = time.time()
        restore_pickplace(cli)
        return ("Sensor_Drift", 1, a_s, a_e)

    def drv_flood_scan(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        # 10s S7 Query Flood
        while not stop.is_set() and (time.time() - t0) < 20.0:
            try:
                read_pickplace_db1(cli)
            except Exception:
                pass
        # 5s TCP PortScan
        for port in SCAN_PORTS:
            if stop.is_set() or (time.time() - t0) >= 25.0:
                break
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.15)
            try:
                s.connect_ex((plc_ip, port))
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

    print("=== Collecting Plant B (Pick & Place @ 192.168.10.20) ===")
    scenarios = [
        run_capture("benign_pickplace_normal", 45.0, iface, plc_ip, drv_benign, lambda _: ("Benign", 0)),
        run_capture("attack_setpoint_minwait", 35.0, iface, plc_ip, drv_setpoint, phase_fn("Setpoint_Manipulation", 35.0)),
        run_capture("attack_actuator_tampering", 35.0, iface, plc_ip, drv_actuator, phase_fn("Actuator_Tampering", 35.0)),
        run_capture("attack_sensor_spoof", 35.0, iface, plc_ip, drv_sensor, phase_fn("Sensor_Drift", 35.0)),
        run_capture("attack_query_flood_portscan", 35.0, iface, plc_ip, drv_flood_scan, phase_fn("Query_Rate_Flood", 35.0)),
    ]
    (OUT_DIR / "manifest.json").write_text(json.dumps(scenarios, indent=2), encoding="utf-8")
    print("\n=== Evaluating candidate-universal-ics-v4-plus on Unseen Plant B ===")
    evaluate_plant_b(scenarios, plc_ip)


if __name__ == "__main__":
    main()
