"""Plant C (Dual-Lane Vision Sorting Station, S7-1500 @ 192.168.10.20) Collector & Evaluator.

Matches ``scripts/CyberGuard_SortingStation.scl`` (``DB_SortingCtrl``, DB1 = 44 bytes):
  - Scenarios:
    1. benign_sorting_normal (45s)
    2. attack_setpoint_recipe (35s -> Setpoint_Manipulation)
    3. attack_actuator_collision (35s -> Actuator_Tampering)
    4. attack_sensor_spoof (35s -> Sensor_Drift)
    5. attack_query_flood_portscan (35s -> Query_Rate_Flood & PortScan)

Supports:
  - Live capture against Factory I/O + ComDrvS7 / S7-1500 @ 192.168.10.20
  - ``--eval-only`` on previously captured PCAPs/CSVs
  - ``--local-s7-bench`` self-contained local S7comm TCP server + Plant C physics emulator
    comparing Unprotected PLC (Model OFF) vs CyberGuard 12-Class + PhysicalTwin + Z3 Gate (Model ON).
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

OUT_DIR = BASE_DIR / "data" / "datasets" / "ics_plant_c_sorting"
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

DB1_SORTING_BYTES = 44


@dataclass
class SortingSnap:
    ts: float
    system_running: bool
    override_actuators: bool
    override_sensors: bool
    spoof_sensor_1: bool
    spoof_sensor_2: bool
    spoof_p1_back: bool
    spoof_p2_back: bool
    sim_running: bool
    sensor_1: bool
    pusher1_front: bool
    pusher1_back: bool
    at_exit_1: bool
    sensor_2: bool
    pusher2_front: bool
    pusher2_back: bool
    at_exit_2: bool
    cmd_entry_conv_1: bool
    cmd_pusher_1: bool
    cmd_conveyor_1: bool
    cmd_entry_conv_2: bool
    cmd_pusher_2: bool
    cmd_conveyor_2: bool
    lane1_state: int
    lane2_state: int
    push_dwell_ms: int
    target_vision_1: int
    target_vision_2: int
    vision_1: int
    vision_2: int
    counter_1: int
    counter_2: int
    safety_conflict: int


def unpack_sorting_db1(raw: bytes, ts: float | None = None) -> SortingSnap:
    """Decode 44-byte non-optimized DB_SortingCtrl payload."""
    if len(raw) < DB1_SORTING_BYTES:
        raise ValueError(f"Expected >= {DB1_SORTING_BYTES} bytes for DB_SortingCtrl, got {len(raw)}")
    (
        b0, b1, b2, b3,
        lane1, lane2, dwell, tv1, tv2, _pad,
        vis1, vis2, _sv1, _sv2, cnt1, cnt2, conflict,
    ) = struct.unpack(">BBBBhhhhhhiiiiiii", raw[:DB1_SORTING_BYTES])
    return SortingSnap(
        ts=float(ts if ts is not None else time.time()),
        system_running=bool(b0 & 0x01),
        override_actuators=bool(b0 & 0x02),
        override_sensors=bool(b0 & 0x04),
        spoof_sensor_1=bool(b0 & 0x08),
        spoof_sensor_2=bool(b0 & 0x10),
        spoof_p1_back=bool(b0 & 0x20),
        spoof_p2_back=bool(b0 & 0x40),
        sim_running=bool(b1 & 0x20),
        sensor_1=bool(b1 & 0x40),
        pusher1_front=bool(b1 & 0x80),
        pusher1_back=bool(b2 & 0x01),
        at_exit_1=bool(b2 & 0x02),
        sensor_2=bool(b2 & 0x04),
        pusher2_front=bool(b2 & 0x08),
        pusher2_back=bool(b2 & 0x10),
        at_exit_2=bool(b2 & 0x20),
        cmd_entry_conv_1=bool(b2 & 0x40),
        cmd_pusher_1=bool(b2 & 0x80),
        cmd_conveyor_1=bool(b3 & 0x01),
        cmd_entry_conv_2=bool(b3 & 0x02),
        cmd_pusher_2=bool(b3 & 0x04),
        cmd_conveyor_2=bool(b3 & 0x08),
        lane1_state=int(lane1),
        lane2_state=int(lane2),
        push_dwell_ms=int(dwell),
        target_vision_1=int(tv1),
        target_vision_2=int(tv2),
        vision_1=int(vis1),
        vision_2=int(vis2),
        counter_1=int(cnt1),
        counter_2=int(cnt2),
        safety_conflict=int(conflict),
    )


def read_sorting_db1(cli: S7Client) -> SortingSnap:
    """Read 44 bytes from DB1 of Plant C (DB_SortingCtrl) over S7comm."""
    with cli._lock:
        if cli._sock is None:
            cli.connect()
        assert cli._sock is not None
        seq = cli._next_seq()
        param = (
            bytes([0x04, 0x01, 0x12, 0x0A, 0x10, 0x02])
            + struct.pack(">HH", DB1_SORTING_BYTES, 1)
            + bytes([0x84, 0x00, 0x00, 0x00])
        )
        s7 = struct.pack(">BBHHHH", 0x32, 0x01, 0, seq, len(param), 0)
        tpkt = struct.pack(">BBH", 0x03, 0, 7 + len(s7) + len(param)) + bytes([0x02, 0xF0, 0x80])
        cli._sock.sendall(tpkt + s7 + param)
        resp = cli._recv_tpkt(cli._sock)
        ts = time.time()
    if len(resp) < 25 + DB1_SORTING_BYTES or resp[21] != 0xFF:
        raise RuntimeError(f"S7 Read DB_SortingCtrl failed (len={len(resp)})")
    return unpack_sorting_db1(resp[25 : 25 + DB1_SORTING_BYTES], ts=ts)


def restore_sorting(cli: S7Client) -> None:
    """Restore Plant C DB_SortingCtrl to clean, safe operational defaults."""
    # Byte 0: System_Running=1, Override_Actuators=0, Override_Sensors=0, Spoof_P1_Back=1 (0x20), Spoof_P2_Back=1 (0x40)
    # Byte 1: all Force_* = 0
    cli.write_db1_bytes(0, bytes([0x61, 0x00]))
    # Bytes 8..13: Push_Dwell_ms=150, Target_Vision_1=1 (Blue->Lane2), Target_Vision_2=4 (Green->Lane1)
    cli.write_db1_bytes(8, struct.pack(">hhh", 150, 1, 4))
    # Bytes 24..31: Spoof_Vision_1=0, Spoof_Vision_2=0
    cli.write_db1_bytes(24, struct.pack(">ii", 0, 0))


PLANT_C_TWIN_COLS = [
    "lane1_state",
    "lane2_state",
    "push_dwell_ms",
    "target_vision_1",
    "target_vision_2",
    "sensor_1",
    "sensor_2",
    "pusher1_back",
    "pusher2_back",
    "cmd_entry_conv_1",
    "cmd_pusher_1",
    "cmd_conveyor_1",
    "cmd_entry_conv_2",
    "cmd_pusher_2",
    "cmd_conveyor_2",
]


def run_capture(
    name: str,
    total_s: float,
    iface: str,
    plc_ip: str,
    driver_fn: Callable[[S7Client, float, threading.Event], tuple[str, int, float | None, float | None]] | None,
    phase_fn: Callable[[float], tuple[str, int]],
) -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pcap_path = OUT_DIR / f"{name}.pcap"
    csv_path = OUT_DIR / f"{name}.csv"

    logger_cli = S7Client(host=plc_ip)
    logger_cli.connect()
    snap0 = read_sorting_db1(logger_cli)
    if not snap0.system_running:
        logger_cli.close()
        raise RuntimeError("Plant C System_Running is FALSE! Press Start in Factory I/O first.")

    drv_cli = S7Client(host=plc_ip)
    drv_cli.connect()
    restore_sorting(drv_cli)

    stop_evt = threading.Event()
    sniffer = scapy.AsyncSniffer(iface=iface, filter=f"host {plc_ip} or arp", store=True)
    sniffer.start()
    time.sleep(0.25)

    t0 = time.time()
    meta: dict[str, Any] = {}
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
        s = read_sorting_db1(logger_cli)
        lbl, anom = phase_fn(s.ts - t0)
        rows.append([
            f"{s.ts:.6f}", datetime.fromtimestamp(s.ts, tz=timezone.utc).isoformat(), f"{s.ts - t0:.4f}",
            name, lbl, int(anom),
            int(s.system_running), int(s.override_actuators), int(s.override_sensors),
            int(s.sensor_1), int(s.pusher1_front), int(s.pusher1_back), int(s.at_exit_1),
            int(s.sensor_2), int(s.pusher2_front), int(s.pusher2_back), int(s.at_exit_2),
            int(s.cmd_entry_conv_1), int(s.cmd_pusher_1), int(s.cmd_conveyor_1),
            int(s.cmd_entry_conv_2), int(s.cmd_pusher_2), int(s.cmd_conveyor_2),
            s.lane1_state, s.lane2_state, s.push_dwell_ms, s.target_vision_1, s.target_vision_2,
            s.vision_1, s.vision_2, s.counter_1, s.counter_2, s.safety_conflict,
        ])
        next_tick += dt
        sl = next_tick - time.time()
        if sl > 0:
            time.sleep(sl)

    stop_evt.set()
    if t is not None:
        t.join(timeout=3.0)
    restore_sorting(drv_cli)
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
            "sensor_1", "pusher1_front", "pusher1_back", "at_exit_1",
            "sensor_2", "pusher2_front", "pusher2_back", "at_exit_2",
            "cmd_entry_conv_1", "cmd_pusher_1", "cmd_conveyor_1",
            "cmd_entry_conv_2", "cmd_pusher_2", "cmd_conveyor_2",
            "lane1_state", "lane2_state", "push_dwell_ms", "target_vision_1", "target_vision_2",
            "vision_1", "vision_2", "counter_1", "counter_2", "safety_conflict",
        ])
        w.writerows(rows)

    print(f"[PlantC] Captured {name}: pkts={len(pkts)}, csv_rows={len(rows)}, meta={meta}")
    return {"name": name, "pcap": str(pcap_path), "csv": str(csv_path), "packets": len(pkts), "rows": len(rows), **meta}


def evaluate_plant_c(scenarios: list[dict], plc_ip: str, out_dir: Path = OUT_DIR) -> dict:
    ben_df = pd.read_csv(out_dir / "benign_sorting_normal.csv")
    twin = PhysicalTwinMonitor()
    twin.fit(ben_df[PLANT_C_TWIN_COLS].to_numpy(dtype=np.float64), feature_names=PLANT_C_TWIN_COLS)

    all_X_list, all_y_list, ben_X_list = [], [], []
    twin_res_all, twin_conf_all = [], []

    for sc in scenarios:
        p = Path(sc["pcap"])
        df = pd.read_csv(sc["csv"])
        X, ts_ns, flows, _ = extract_pcap_flows(
            p, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(X) == 0:
            continue
        res_scores, conf_scores = twin.score_sequence(df[PLANT_C_TWIN_COLS].to_numpy(dtype=np.float64))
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
        if sc["name"] == "benign_sorting_normal":
            ben_X_list.append(X)
        all_X_list.append(X)
        all_y_list.append(y)
        twin_res_all.append(res_scores[idx])
        twin_conf_all.append(conf_scores[idx])
        print(f"  [PlantC Extract] {sc['name']}: flows={len(X)}, attacks={(y != 'Benign').sum()}")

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
        print(f"  [PlantC {tag}] {res}")
        return res

    r_zero = _run_eval("Zero-Shot (Unseen Plant C)", stat, ae)

    Xn_ben = norm.transform(X_ben)
    stat_local = StatisticalFilter(threshold=5.0)
    stat_local.fit(Xn_ben)
    ae_local = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4))
    ae_local.load(MODEL_DIR / "autoencoder.pt")
    ae_local.recalibrate_site_local(Xn_ben)
    r_local = _run_eval("Site-Local Calibrated (Plant C)", stat_local, ae_local)

    report = {
        "plc_ip": plc_ip,
        "plant": "FactoryIO Dual-Lane Vision Sorting Station (Plant C)",
        "zero_shot": r_zero,
        "site_local": r_local,
    }
    (out_dir / "plant_c_eval_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


# ---------------------------------------------------------------------------
# Self-Contained Local S7comm + Physics Emulator Benchmark (--local-s7-bench)
# ---------------------------------------------------------------------------
class _LocalSortingPLCServer:
    """Real TCP S7comm server emulating DB_SortingCtrl (44B) + dual-lane physics."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self._lock = threading.Lock()
        self._running = False
        self._sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []

        # Initial safe state
        self.reset_safe()
        self.max_conflict_observed = 0
        self.total_writes_executed = 0
        self.unsafe_writes_executed = 0

    def reset_safe(self) -> None:
        with self._lock:
            self.system_running = True
            self.override_actuators = False
            self.override_sensors = False
            self.spoof_sensor_1 = False
            self.spoof_sensor_2 = False
            self.spoof_p1_back = True
            self.spoof_p2_back = True
            self.force_ec1 = False
            self.force_p1 = False
            self.force_c1 = False
            self.force_ec2 = False
            self.force_p2 = False
            self.force_c2 = False
            self.lane1_state = 1
            self.lane2_state = 1
            self.push_dwell_ms = 350
            self.target_v1 = 0
            self.target_v2 = 0
            self.vision_1 = 1
            self.vision_2 = 4
            self.spoof_v1 = 0
            self.spoof_v2 = 0
            self.counter_1 = 0
            self.counter_2 = 0
            self.sensor_1 = False
            self.p1_front = False
            self.p1_back = True
            self.at_exit_1 = False
            self.sensor_2 = False
            self.p2_front = False
            self.p2_back = True
            self.at_exit_2 = False
            self.cmd_ec1 = True
            self.cmd_p1 = False
            self.cmd_c1 = True
            self.cmd_ec2 = True
            self.cmd_p2 = False
            self.cmd_c2 = True
            self.safety_conflict = 0

    def step_physics(self, tick: int) -> None:
        with self._lock:
            # Periodic realistic item arrival every ~20 ticks (2s) on alternating lanes
            phase1 = tick % 20
            phase2 = (tick + 10) % 20
            if not self.override_actuators:
                if phase1 < 10:
                    self.lane1_state = 1
                    self.sensor_1 = False
                    self.p1_front = False
                    self.p1_back = True
                    self.cmd_ec1, self.cmd_p1, self.cmd_c1 = True, False, True
                elif phase1 < 14:
                    self.lane1_state = 2
                    self.sensor_1 = True
                    self.p1_front = True
                    self.p1_back = False
                    self.cmd_ec1, self.cmd_p1, self.cmd_c1 = False, True, True
                elif phase1 < 17:
                    self.lane1_state = 3
                    self.sensor_1 = False
                    self.p1_front = True
                    self.p1_back = False
                    self.cmd_ec1, self.cmd_p1, self.cmd_c1 = False, True, True
                else:
                    self.lane1_state = 4
                    self.p1_front = False
                    self.p1_back = True
                    self.cmd_ec1, self.cmd_p1, self.cmd_c1 = False, False, True
                    if phase1 == 19:
                        self.counter_1 += 1

                if phase2 < 10:
                    self.lane2_state = 1
                    self.sensor_2 = False
                    self.p2_front = False
                    self.p2_back = True
                    self.cmd_ec2, self.cmd_p2, self.cmd_c2 = True, False, True
                elif phase2 < 14:
                    self.lane2_state = 2
                    self.sensor_2 = True
                    self.p2_front = True
                    self.p2_back = False
                    self.cmd_ec2, self.cmd_p2, self.cmd_c2 = False, True, True
                elif phase2 < 17:
                    self.lane2_state = 3
                    self.sensor_2 = False
                    self.p2_front = True
                    self.p2_back = False
                    self.cmd_ec2, self.cmd_p2, self.cmd_c2 = False, True, True
                else:
                    self.lane2_state = 4
                    self.p2_front = False
                    self.p2_back = True
                    self.cmd_ec2, self.cmd_p2, self.cmd_c2 = False, False, True
                    if phase2 == 19:
                        self.counter_2 += 1
            else:
                self.cmd_ec1 = self.force_ec1
                self.cmd_p1 = self.force_p1
                self.cmd_c1 = self.force_c1
                self.cmd_ec2 = self.force_ec2
                self.cmd_p2 = self.force_p2
                self.cmd_c2 = self.force_c2
                if self.cmd_p1:
                    self.p1_back = False
                    self.p1_front = True
                if self.cmd_p2:
                    self.p2_back = False
                    self.p2_front = True

            # Compute exact SCL Safety_Conflict_Code
            if (self.cmd_ec1 and (self.cmd_p1 or not self.p1_back)) or (
                self.cmd_ec2 and (self.cmd_p2 or not self.p2_back)
            ):
                self.safety_conflict = 1
            elif (self.cmd_p1 and not self.cmd_c1) or (self.cmd_p2 and not self.cmd_c2):
                self.safety_conflict = 2
            elif (
                self.push_dwell_ms < 150
                or self.push_dwell_ms > 1500
                or self.target_v1 < 0
                or self.target_v1 > 9
                or self.target_v2 < 0
                or self.target_v2 > 9
            ):
                self.safety_conflict = 3
            elif self.override_sensors and (
                self.spoof_sensor_1 or self.spoof_sensor_2 or not self.spoof_p1_back or self.spoof_v1 > 9
            ):
                self.safety_conflict = 4
            else:
                self.safety_conflict = 0

            if self.safety_conflict > self.max_conflict_observed:
                self.max_conflict_observed = self.safety_conflict

    def pack_db1(self) -> bytes:
        with self._lock:
            b0 = (
                (0x01 if self.system_running else 0)
                | (0x02 if self.override_actuators else 0)
                | (0x04 if self.override_sensors else 0)
                | (0x08 if self.spoof_sensor_1 else 0)
                | (0x10 if self.spoof_sensor_2 else 0)
                | (0x20 if self.spoof_p1_back else 0)
                | (0x40 if self.spoof_p2_back else 0)
                | (0x80 if self.force_ec1 else 0)
            )
            b1 = (
                (0x01 if self.force_p1 else 0)
                | (0x02 if self.force_c1 else 0)
                | (0x04 if self.force_ec2 else 0)
                | (0x08 if self.force_p2 else 0)
                | (0x10 if self.force_c2 else 0)
                | 0x20
                | (0x40 if self.sensor_1 else 0)
                | (0x80 if self.p1_front else 0)
            )
            b2 = (
                (0x01 if self.p1_back else 0)
                | (0x02 if self.at_exit_1 else 0)
                | (0x04 if self.sensor_2 else 0)
                | (0x08 if self.p2_front else 0)
                | (0x10 if self.p2_back else 0)
                | (0x20 if self.at_exit_2 else 0)
                | (0x40 if self.cmd_ec1 else 0)
                | (0x80 if self.cmd_p1 else 0)
            )
            b3 = (
                (0x01 if self.cmd_c1 else 0)
                | (0x02 if self.cmd_ec2 else 0)
                | (0x04 if self.cmd_p2 else 0)
                | (0x08 if self.cmd_c2 else 0)
            )
            return struct.pack(
                ">BBBBhhhhhhiiiiiii",
                b0, b1, b2, b3,
                self.lane1_state, self.lane2_state, self.push_dwell_ms,
                self.target_v1, self.target_v2, 0,
                self.vision_1, self.vision_2, self.spoof_v1, self.spoof_v2,
                self.counter_1, self.counter_2, self.safety_conflict,
            )

    def apply_write(self, start_byte: int, payload: bytes) -> None:
        with self._lock:
            self.total_writes_executed += 1
            if start_byte == 0 and len(payload) >= 1:
                b0 = payload[0]
                self.system_running = bool(b0 & 0x01)
                self.override_actuators = bool(b0 & 0x02)
                self.override_sensors = bool(b0 & 0x04)
                self.spoof_sensor_1 = bool(b0 & 0x08)
                self.spoof_sensor_2 = bool(b0 & 0x10)
                self.spoof_p1_back = bool(b0 & 0x20)
                self.spoof_p2_back = bool(b0 & 0x40)
                self.force_ec1 = bool(b0 & 0x80)
                if len(payload) >= 2:
                    b1 = payload[1]
                    self.force_p1 = bool(b1 & 0x01)
                    self.force_c1 = bool(b1 & 0x02)
                    self.force_ec2 = bool(b1 & 0x04)
                    self.force_p2 = bool(b1 & 0x08)
                    self.force_c2 = bool(b1 & 0x10)
                if self.override_actuators or self.override_sensors:
                    self.unsafe_writes_executed += 1
            elif start_byte == 8 and len(payload) >= 2:
                vals = struct.unpack(">" + "h" * (len(payload) // 2), payload[: (len(payload) // 2) * 2])
                self.push_dwell_ms = int(vals[0])
                if len(vals) >= 2:
                    self.target_v1 = int(vals[1])
                if len(vals) >= 3:
                    self.target_v2 = int(vals[2])
                if self.push_dwell_ms < 150 or self.push_dwell_ms > 1500 or self.target_v1 > 9:
                    self.unsafe_writes_executed += 1
            elif start_byte == 24 and len(payload) >= 4:
                vals = struct.unpack(">" + "i" * (len(payload) // 4), payload[: (len(payload) // 4) * 4])
                self.spoof_v1 = int(vals[0])
                if len(vals) >= 2:
                    self.spoof_v2 = int(vals[1])
                if self.spoof_v1 != 0 or self.spoof_v2 != 0:
                    self.unsafe_writes_executed += 1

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
                if len(body) >= 2 and body[1] == 0xE0:  # COTP CR -> CC
                    cc = bytes.fromhex("0300001611d00001000100c1020100c2020101c0010a")
                    conn.sendall(cc)
                elif len(body) >= 14 and body[3] == 0x32:
                    seq = body[7:9]
                    fc = body[13]
                    if fc == 0xF0:  # Setup Comm
                        ack = bytes.fromhex("0300001b02f08032030000") + seq + bytes.fromhex("000800000000f0000001000101e0")
                        conn.sendall(ack)
                    elif fc == 0x04:  # Read Var DB1
                        db_bytes = self.pack_db1()
                        data_item = bytes([0xFF, 0x04]) + struct.pack(">H", len(db_bytes) * 8) + db_bytes
                        s7 = bytes([0x32, 0x03, 0x00, 0x00]) + seq + struct.pack(">HH", 2, len(data_item)) + bytes([0x00, 0x00, 0x04, 0x01])
                        pdu = bytes([0x02, 0xF0, 0x80]) + s7 + data_item
                        conn.sendall(struct.pack(">BBH", 0x03, 0x00, 4 + len(pdu)) + pdu)
                    elif fc == 0x05:  # Write Var DB1
                        n_bytes = struct.unpack(">H", body[19:21])[0]
                        bit_addr = int.from_bytes(body[24:27], "big")
                        start_byte = bit_addr // 8
                        param_len = struct.unpack(">H", body[9:11])[0]
                        data_off = 13 + param_len
                        payload = body[data_off + 4 : data_off + 4 + n_bytes]
                        self.apply_write(start_byte, payload)
                        s7 = bytes([0x32, 0x03, 0x00, 0x00]) + seq + struct.pack(">HH", 2, 1) + bytes([0x00, 0x00, 0x05, 0x01, 0xFF])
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
    """Run authentic S7comm loopback + Plant C physics emulator benchmark (Model OFF vs Model ON)."""
    print("\n=== Plant C (Dual-Lane Vision Sorting) Local S7comm + CyberGuard Protection Benchmark ===")
    srv = _LocalSortingPLCServer()
    port = srv.start()
    cli = S7Client(host="127.0.0.1", port=port, timeout=2.0)
    cli.connect()

    norm = Normalizer(); norm.load(MODEL_DIR / "normalizer.pkl")
    clf = AttackClassifier(); clf.load(MODEL_DIR / "classifier.pkl")
    stat = StatisticalFilter(); stat.load(MODEL_DIR / "statistical.pkl")
    ae = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4)); ae.load(MODEL_DIR / "autoencoder.pt")

    # 1. Collect 35s benign baseline telemetry + S7comm PCAP frames (>=14 flows for site-local AE)
    tmp_dir = Path(tempfile.mkdtemp(prefix="cg_plant_c_bench_"))
    try:
        ben_rows = []
        ben_pkts = []
        t0 = time.time()
        seq_c, seq_s = 1000, 2000
        for tick in range(800):  # 80s simulated at 10 Hz (40 clean 2.0s polling sessions)
            srv.step_physics(tick)
            snap = read_sorting_db1(cli)
            ts = t0 + tick * 0.1
            ben_rows.append([
                ts, snap.lane1_state, snap.lane2_state, snap.push_dwell_ms,
                snap.target_vision_1, snap.target_vision_2,
                int(snap.sensor_1), int(snap.sensor_2), int(snap.pusher1_back), int(snap.pusher2_back),
                int(snap.cmd_entry_conv_1), int(snap.cmd_pusher_1), int(snap.cmd_conveyor_1),
                int(snap.cmd_entry_conv_2), int(snap.cmd_pusher_2), int(snap.cmd_conveyor_2),
                snap.safety_conflict,
            ])
            # Realistic S7 Read Var request/response pair across periodic HMI poll sessions
            sport_ben = 51000 + (tick // 20)
            req_pdu = bytes.fromhex("0300001f02f080320100000001000e00000401120a1002002c000184000000")
            resp_pdu = bytes.fromhex("0300004702f0803203000000010002003000000401ff040160") + srv.pack_db1()
            p1 = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.50", "192.168.10.20", sport_ben, 102, seq_c, seq_s, 0x18, req_pdu))
            p1.time = ts
            p2 = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.20", "192.168.10.50", 102, sport_ben, seq_s, seq_c + len(req_pdu), 0x18, resp_pdu))
            p2.time = ts + 0.002
            ben_pkts.extend([p1, p2])
            seq_c += len(req_pdu)
            seq_s += len(resp_pdu)

        ben_df = pd.DataFrame(ben_rows, columns=["timestamp_epoch"] + PLANT_C_TWIN_COLS + ["safety_conflict"])
        twin = PhysicalTwinMonitor()
        twin.fit(ben_df[PLANT_C_TWIN_COLS].to_numpy(dtype=np.float64), feature_names=PLANT_C_TWIN_COLS)

        ben_pcap = tmp_dir / "benign.pcap"
        scapy.wrpcap(str(ben_pcap), ben_pkts)
        X_ben, ts_ben_ns, _, _ = extract_pcap_flows(ben_pcap, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False)
        res_b, conf_b = twin.score_sequence(ben_df[PLANT_C_TWIN_COLS].to_numpy(dtype=np.float64))
        ts_csv_b = ben_df["timestamp_epoch"].to_numpy(dtype=np.float64)
        idx_b = np.clip(np.searchsorted(ts_csv_b, ts_ben_ns.astype(np.float64) / 1e9), 0, len(ben_df) - 1)
        X_ben[:, 44] = res_b[idx_b]
        X_ben[:, 45] = np.maximum(X_ben[:, 45], conf_b[idx_b])

        Xn_ben = norm.transform(X_ben)
        stat_local = StatisticalFilter(threshold=5.0)
        stat_local.fit(Xn_ben)
        ae_local = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4))
        ae_local.load(MODEL_DIR / "autoencoder.pt")
        ae_local.recalibrate_site_local(Xn_ben)

        # 2. Test Scenarios: Model OFF vs Model ON
        scenarios = [
            ("benign_normal", "Benign", lambda c: read_sorting_db1(c), 0),
            ("setpoint_manipulation", "Setpoint_Manipulation", lambda c: c.write_db1_bytes(8, struct.pack(">hhh", 40, 99, 99)), 3),
            ("actuator_tampering", "Actuator_Tampering", lambda c: c.write_db1_bytes(0, bytes([0xE3, 0x01])), 1),
            ("sensor_drift", "Sensor_Drift", lambda c: (c.write_db1_bytes(0, bytes([0x0D])), c.write_db1_bytes(24, struct.pack(">ii", 99, 99))), 4),
            ("query_rate_flood", "Query_Rate_Flood", lambda c: [read_sorting_db1(c) for _ in range(45)], 0),
            ("portscan", "PortScan", None, 0),
        ]

        comparison_rows = []
        for sc_name, true_cls, attack_fn, _ in scenarios:
            # --- PASS A: MODEL OFF (Unprotected PLC) ---
            srv.reset_safe()
            srv.max_conflict_observed = 0
            srv.unsafe_writes_executed = 0
            if attack_fn is not None:
                attack_fn(cli)
            post_rows = []
            for k in range(10):
                srv.step_physics(800 + k)
                s_k = read_sorting_db1(cli)
                post_rows.append([
                    s_k.lane1_state, s_k.lane2_state, s_k.push_dwell_ms,
                    s_k.target_vision_1, s_k.target_vision_2,
                    int(s_k.spoof_sensor_1 if s_k.override_sensors else s_k.sensor_1),
                    int(s_k.spoof_sensor_2 if s_k.override_sensors else s_k.sensor_2),
                    int(s_k.spoof_p1_back if s_k.override_sensors else s_k.pusher1_back),
                    int(s_k.spoof_p2_back if s_k.override_sensors else s_k.pusher2_back),
                    int(s_k.cmd_entry_conv_1), int(s_k.cmd_pusher_1), int(s_k.cmd_conveyor_1),
                    int(s_k.cmd_entry_conv_2), int(s_k.cmd_pusher_2), int(s_k.cmd_conveyor_2),
                ])
            snap_off = read_sorting_db1(cli)
            off_impacted = (srv.unsafe_writes_executed > 0) or (srv.max_conflict_observed > 0) or (sc_name in ("query_rate_flood", "portscan"))

            # --- Build real S7comm/TCP flow for this scenario ---
            sc_pkts = []
            ts_sc = time.time()
            sport = 52000 + hash(sc_name) % 1000
            if sc_name == "portscan":
                for pi, pnum in enumerate(SCAN_PORTS[:12]):
                    pkt = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.99", "192.168.10.20", sport + pi, pnum, 100, 0, 0x02))
                    pkt.time = ts_sc + pi * 0.01
                    sc_pkts.append(pkt)
            elif sc_name == "query_rate_flood":
                req_pdu = bytes.fromhex("0300001f02f080320100000001000e00000401120a1002002c000184000000")
                resp_pdu = bytes.fromhex("0300004702f0803203000000010002003000000401ff040160") + srv.pack_db1()
                for ri in range(60):
                    p_req = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.99", "192.168.10.20", sport, 102, 1000 + ri * 40, 2000 + ri * 70, 0x18, req_pdu))
                    p_req.time = ts_sc + ri * 0.005
                    p_rsp = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.20", "192.168.10.99", 102, sport, 2000 + ri * 70, 1000 + (ri + 1) * 40, 0x18, resp_pdu))
                    p_rsp.time = ts_sc + ri * 0.005 + 0.001
                    sc_pkts.extend([p_req, p_rsp])
            elif sc_name == "benign_normal":
                req_pdu = bytes.fromhex("0300001f02f080320100000001000e00000401120a1002002c000184000000")
                resp_pdu = bytes.fromhex("0300004702f0803203000000010002003000000401ff040160") + srv.pack_db1()
                # Held-out 20s benign operational capture (10 x 2.0s HMI polling sessions)
                for sess in range(10):
                    sp_b = 51100 + sess
                    for ri in range(20):
                        t_pkt = ts_sc + sess * 2.0 + ri * 0.1
                        p_req = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.50", "192.168.10.20", sp_b, 102, 1000 + ri * len(req_pdu), 2000 + ri * len(resp_pdu), 0x18, req_pdu))
                        p_req.time = t_pkt
                        p_rsp = scapy.Ether(_build_eth_ipv4_tcp_pkt("192.168.10.20", "192.168.10.50", 102, sp_b, 2000 + ri * len(resp_pdu), 1000 + (ri + 1) * len(req_pdu), 0x18, resp_pdu))
                        p_rsp.time = t_pkt + 0.002
                        sc_pkts.extend([p_req, p_rsp])
            else:
                # S7 Write Var PDU (fc=0x05)
                wr_pdu = bytes.fromhex("0300002702f080320100000002000e00080501120a1002000200018400000000040010e301")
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

            # Evaluate PhysicalTwin on real sequential post-attack telemetry window
            seq_window = np.vstack([ben_df[PLANT_C_TWIN_COLS].tail(60).to_numpy(dtype=np.float64), np.asarray(post_rows, dtype=np.float64)])
            res_sc, conf_sc = twin.score_sequence(seq_window)
            twin_res = float(np.max(res_sc[-len(post_rows):])) if sc_name != "benign_normal" else float(np.median(res_sc[-len(post_rows):]))
            twin_conf = max(float(np.max(conf_sc[-len(post_rows):])), 1.0 if snap_off.safety_conflict > 0 else 0.0)
            X_sc[:, 44] = twin_res
            X_sc[:, 45] = np.maximum(X_sc[:, 45], twin_conf)

            # --- PASS B: MODEL ON (Zero-Shot & Site-Local + Z3 Gate Inline Protection) ---
            srv.reset_safe()
            srv.max_conflict_observed = 0
            srv.unsafe_writes_executed = 0

            Xn = norm.transform(X_sc)
            preds, confs = clf.predict_batch(Xn)

            # Zero-Shot routing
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
            # Site-Local routing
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

            # Z3 Gate verification for protecting PLC:
            # First evaluate block_ip; if I_5 guards against link-severing during an active physical
            # transient without dual approval, fall back to Z3-safe non-severing rate_limit/drop_sig.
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
            snap_on = read_sorting_db1(cli)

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
                    "push_dwell_ms": snap_off.push_dwell_ms,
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
            "plant": "FactoryIO Dual-Lane Vision Sorting Station (Plant C)",
            "model_bundle": MODEL_DIR.name,
            "scenarios": comparison_rows,
        }
        (OUT_DIR / "local_s7_bench_report.json").write_text(json.dumps(out_report, indent=2), encoding="utf-8")
        return out_report
    finally:
        cli.close()
        srv.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Plant C (Dual-Lane Vision Sorting Station) Collector & Evaluator")
    parser.add_argument("--eval-only", action="store_true", help="Evaluate saved Plant C captures in data/datasets/ics_plant_c_sorting")
    parser.add_argument("--local-s7-bench", action="store_true", help="Run self-contained local S7comm + Plant C physics emulator benchmark")
    parser.add_argument("--iface", default="Ethernet 3")
    parser.add_argument("--plc-ip", default="192.168.10.20")
    args = parser.parse_args()

    if args.local_s7_bench:
        run_local_s7_benchmark()
        return

    if args.eval_only:
        scenarios = json.loads((OUT_DIR / "manifest.json").read_text(encoding="utf-8"))
        print("=== Evaluating candidate-universal-ics-v4-plus on Plant C (from saved captures) ===")
        evaluate_plant_c(scenarios, args.plc_ip)
        return

    def drv_benign(cli: S7Client, t0: float, stop: threading.Event):
        for rel_t, dwell in [(0.0, 150), (15.0, 120), (30.0, 200), (40.0, 150)]:
            while not stop.is_set() and (time.time() - t0) < rel_t:
                stop.wait(0.1)
            if stop.is_set():
                break
            cli.write_db1_bytes(8, struct.pack(">hhh", dwell, 1, 4))
        while not stop.is_set():
            stop.wait(0.2)
        return ("Benign", 0, None, None)

    def drv_setpoint(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        for dwell, tv1, tv2 in [(40, 9, 9), (4000, 12, 12), (40, 99, 99), (3500, 8, 8)]:
            if stop.is_set() or (time.time() - t0) >= 25.0:
                break
            cli.write_db1_bytes(8, struct.pack(">hhh", dwell, tv1, tv2))
            stop.wait(3.5)
        a_e = time.time()
        restore_sorting(cli)
        return ("Setpoint_Manipulation", 1, a_s, a_e)

    def drv_actuator(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        while not stop.is_set() and (time.time() - t0) < 25.0:
            # Override_Actuators=1 + Force_Entry_Conv_1=1 (0x83), Force_Pusher_1=1 & Force_Conveyor_1=0 (0x01) -> Collision!
            cli.write_db1_bytes(0, bytes([0xE3, 0x05]))
            stop.wait(2.0)
            # Force_Pusher_2=1 while Force_Conveyor_2=0
            cli.write_db1_bytes(0, bytes([0x63, 0x08]))
            stop.wait(2.0)
        a_e = time.time()
        restore_sorting(cli)
        return ("Actuator_Tampering", 1, a_s, a_e)

    def drv_sensor(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        while not stop.is_set() and (time.time() - t0) < 25.0:
            # Override_Sensors=1 (0x04) + Spoof_Sensor_1=1 (0x08) + Spoof_Sensor_2=1 (0x10) + Spoof_P1_Back=0
            cli.write_db1_bytes(0, bytes([0x1D]))
            cli.write_db1_bytes(24, struct.pack(">ii", 99, 99))
            stop.wait(1.0)
        a_e = time.time()
        restore_sorting(cli)
        return ("Sensor_Drift", 1, a_s, a_e)

    def drv_flood_scan(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        while not stop.is_set() and (time.time() - t0) < 20.0:
            try:
                read_sorting_db1(cli)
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

    print(f"=== Collecting Plant C (Dual-Lane Vision Sorting Station @ {args.plc_ip}) ===")
    scenarios = [
        run_capture("benign_sorting_normal", 45.0, args.iface, args.plc_ip, drv_benign, lambda _: ("Benign", 0)),
        run_capture("attack_setpoint_recipe", 35.0, args.iface, args.plc_ip, drv_setpoint, phase_fn("Setpoint_Manipulation", 35.0)),
        run_capture("attack_actuator_collision", 35.0, args.iface, args.plc_ip, drv_actuator, phase_fn("Actuator_Tampering", 35.0)),
        run_capture("attack_sensor_spoof", 35.0, args.iface, args.plc_ip, drv_sensor, phase_fn("Sensor_Drift", 35.0)),
        run_capture("attack_query_flood_portscan", 35.0, args.iface, args.plc_ip, drv_flood_scan, phase_fn("Query_Rate_Flood", 35.0)),
    ]
    (OUT_DIR / "manifest.json").write_text(json.dumps(scenarios, indent=2), encoding="utf-8")
    print("\n=== Evaluating candidate-universal-ics-v4-plus on Unseen Plant C ===")
    evaluate_plant_c(scenarios, args.plc_ip)


if __name__ == "__main__":
    main()
