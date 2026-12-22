"""Extended disjoint live capture collector for Plant D (Automated Warehouse @ 192.168.10.20).

Collects strictly capture-disjoint Train, Benign-Only Calibration, and Held-Out Benign
sessions in ``data/datasets/ics_plant_d_warehouse/extended/`` while keeping the original
5-scenario ``manifest.json`` in ``data/datasets/ics_plant_d_warehouse/`` untouched as an
independent held-out evaluation suite.
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import scripts.collect_plant_d_warehouse as pd_col
from scripts.collect_ics_dataset import S7Client

EXT_DIR = pd_col.OUT_DIR / "extended"


def _verify_safe(plc_ip: str) -> None:
    cli = S7Client(host=plc_ip)
    cli.connect()
    try:
        db_num = pd_col.resolve_warehouse_db(cli)
        pd_col.restore_warehouse(cli, db_num=db_num)
        time.sleep(0.3)
        snap = pd_col.read_warehouse_db(cli, db_num=db_num)
        if snap.safety_conflict != 0:
            pd_col.restore_warehouse(cli, db_num=db_num)
            time.sleep(0.5)
            snap = pd_col.read_warehouse_db(cli, db_num=db_num)
        print(
            f"  [SafetyCheck] DB{snap.db_num} system_running={snap.system_running} "
            f"safety_conflict={snap.safety_conflict} fsm={snap.fsm_state} dwell={snap.lift_dwell_ms}"
        )
    finally:
        cli.close()


def _run_extended_capture(
    name: str,
    split: str,
    total_s: float,
    iface: str,
    plc_ip: str,
    driver_fn,
    phase_fn,
) -> dict:
    orig_out = pd_col.OUT_DIR
    pd_col.OUT_DIR = EXT_DIR
    try:
        meta = pd_col.run_capture(name, total_s, iface, plc_ip, driver_fn, phase_fn)
        meta["split"] = split
    finally:
        pd_col.OUT_DIR = orig_out
    _verify_safe(plc_ip)
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Extended Disjoint Plant D Live Collector")
    parser.add_argument("--iface", default="Ethernet 3")
    parser.add_argument("--plc-ip", default="192.168.10.20")
    args = parser.parse_args()

    EXT_DIR.mkdir(parents=True, exist_ok=True)

    def make_drv_benign(dwell_seq: list[tuple[float, int]]):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            for rel_t, dwell in dwell_seq:
                while not stop.is_set() and (time.time() - t0) < rel_t:
                    stop.wait(0.1)
                if stop.is_set():
                    break
                pd_col.write_db_bytes(cli, db, 6, struct.pack(">h", dwell))
            while not stop.is_set():
                stop.wait(0.2)
            return ("Benign", 0, None, None)
        return _drv

    def make_drv_setpoint(pairs: list[tuple[int, int]], total_s: float):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 10.0:
                stop.wait(0.1)
            a_s = time.time()
            pd_col.write_db_bytes(cli, db, 1, bytes([0x20]))  # Override_Target = 1
            idx = 0
            while not stop.is_set() and (time.time() - t0) < (total_s - 10.0):
                dwell, tgt = pairs[idx % len(pairs)]
                pd_col.write_db_bytes(cli, db, 6, struct.pack(">h", dwell))
                pd_col.write_db_bytes(cli, db, 20, struct.pack(">i", tgt))
                idx += 1
                stop.wait(3.0)
            a_e = time.time()
            pd_col.restore_warehouse(cli, db_num=db)
            return ("Setpoint_Manipulation", 1, a_s, a_e)
        return _drv

    def make_drv_actuator(total_s: float, variant: int = 0):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 10.0:
                stop.wait(0.1)
            a_s = time.time()
            while not stop.is_set() and (time.time() - t0) < (total_s - 10.0):
                if variant == 0:
                    pd_col.write_db_bytes(cli, db, 0, bytes([0x3B, 0x07]))
                    stop.wait(2.0)
                    pd_col.write_db_bytes(cli, db, 0, bytes([0xBB, 0x25]))
                    pd_col.write_db_bytes(cli, db, 20, struct.pack(">i", 25))
                    stop.wait(2.0)
                else:
                    pd_col.write_db_bytes(cli, db, 0, bytes([0x3B, 0x1E]))
                    stop.wait(2.0)
                    pd_col.write_db_bytes(cli, db, 0, bytes([0x3B, 0x2B]))
                    pd_col.write_db_bytes(cli, db, 20, struct.pack(">i", 12))
                    stop.wait(2.0)
            a_e = time.time()
            pd_col.restore_warehouse(cli, db_num=db)
            return ("Actuator_Tampering", 1, a_s, a_e)
        return _drv

    def make_drv_sensor(total_s: float, variant: int = 0):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 10.0:
                stop.wait(0.1)
            a_s = time.time()
            while not stop.is_set() and (time.time() - t0) < (total_s - 10.0):
                if variant == 0:
                    pd_col.write_db_bytes(cli, db, 0, bytes([0x05]))
                    stop.wait(1.0)
                else:
                    pd_col.write_db_bytes(cli, db, 0, bytes([0x0D]))
                    stop.wait(1.0)
                    pd_col.write_db_bytes(cli, db, 0, bytes([0x15]))
                    stop.wait(1.0)
            a_e = time.time()
            pd_col.restore_warehouse(cli, db_num=db)
            return ("Sensor_Drift", 1, a_s, a_e)
        return _drv

    def drv_pure_flood(cli: S7Client, db: int, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        while not stop.is_set() and (time.time() - t0) < 35.0:
            try:
                pd_col.read_warehouse_db(cli, db_num=db)
            except Exception:
                pass
        a_e = time.time()
        return ("Query_Rate_Flood", 1, a_s, a_e)

    def drv_pure_portscan(cli: S7Client, db: int, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < 10.0:
            stop.wait(0.1)
        a_s = time.time()
        ports = pd_col.SCAN_PORTS + [8080, 8443, 9000, 161, 389, 636, 1433, 3306, 5432, 5900]
        while not stop.is_set() and (time.time() - t0) < 35.0:
            for port in ports:
                if stop.is_set() or (time.time() - t0) >= 35.0:
                    break
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.12)
                try:
                    s.connect_ex((args.plc_ip, port))
                finally:
                    s.close()
            stop.wait(0.2)
        a_e = time.time()
        return ("PortScan", 1, a_s, a_e)

    def phase_fn(lbl: str, total_s: float):
        def _p(rel: float):
            if rel < 10.0:
                return ("Benign", 0)
            if rel < (total_s - 10.0):
                return (lbl, 1)
            return ("Recovery", -1)
        return _p

    print(f"=== Collecting Extended Disjoint Plant D Sessions @ {args.plc_ip} ===")
    _verify_safe(args.plc_ip)

    specs = [
        ("train_benign_1", "train", 90.0, make_drv_benign([(0.0, 350), (20.0, 300), (45.0, 400), (70.0, 350)]), lambda _: ("Benign", 0)),
        ("train_benign_2", "train", 90.0, make_drv_benign([(0.0, 280), (25.0, 350), (50.0, 430), (75.0, 350)]), lambda _: ("Benign", 0)),
        ("train_attack_setpoint_1", "train", 45.0, make_drv_setpoint([(40, 99), (3200, 0), (50, 99)], 45.0), phase_fn("Setpoint_Manipulation", 45.0)),
        ("train_attack_setpoint_2", "train", 45.0, make_drv_setpoint([(60, 110), (2900, 0), (80, 75)], 45.0), phase_fn("Setpoint_Manipulation", 45.0)),
        ("train_attack_actuator_1", "train", 45.0, make_drv_actuator(45.0, 0), phase_fn("Actuator_Tampering", 45.0)),
        ("train_attack_actuator_2", "train", 45.0, make_drv_actuator(45.0, 1), phase_fn("Actuator_Tampering", 45.0)),
        ("train_attack_sensor_1", "train", 45.0, make_drv_sensor(45.0, 0), phase_fn("Sensor_Drift", 45.0)),
        ("train_attack_sensor_2", "train", 45.0, make_drv_sensor(45.0, 1), phase_fn("Sensor_Drift", 45.0)),
        ("train_attack_flood_1", "train", 45.0, drv_pure_flood, phase_fn("Query_Rate_Flood", 45.0)),
        ("train_attack_portscan_1", "train", 45.0, drv_pure_portscan, phase_fn("PortScan", 45.0)),
        ("cal_benign_1", "cal", 75.0, make_drv_benign([(0.0, 350), (25.0, 320), (50.0, 380)]), lambda _: ("Benign", 0)),
        ("test_benign_heldout", "test", 90.0, make_drv_benign([(0.0, 350), (30.0, 310), (60.0, 390)]), lambda _: ("Benign", 0)),
    ]

    manifest = []
    for name, split, total_s, drv, ph in specs:
        m = _run_extended_capture(name, split, total_s, args.iface, args.plc_ip, drv, ph)
        manifest.append(m)
        (EXT_DIR / "extended_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print(f"=== Extended Plant D collection complete: {len(manifest)} sessions saved to {EXT_DIR} ===")


if __name__ == "__main__":
    main()
