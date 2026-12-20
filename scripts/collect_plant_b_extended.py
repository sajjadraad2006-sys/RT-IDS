"""Extended Capture-Disjoint Live Collector for Plant B (Pick & Place @ 192.168.10.20).

Auto-detects ``DB_PickPlaceCtrl`` (20 bytes; e.g., DB3) and captures strictly
capture-disjoint ``train``, ``cal`` (including 180+ benign flows for valid
site-local calibration!), and ``test`` sessions into
``data/datasets/ics_plant_b_pickplace/extended/``, keeping the original
5-scenario ``manifest.json`` completely untouched.

Also adds realistic multi-session SCADA/HMI polling cadences and legitimate
HMI ``Min_Wait_ms`` recipe changes during benign runs so downstream IDS models
do NOT over-penalize benign S7 writes or varied polling intervals.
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
from datetime import datetime, timezone
from pathlib import Path

import scapy.all as scapy

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import scripts.collect_plant_b_pickplace as pb_col
from scripts.collect_ics_dataset import S7Client
from scripts.collect_plant_d_warehouse import write_db_bytes

EXT_DIR = pb_col.OUT_DIR / "extended"
EXT_SCAN_PORTS = [
    21, 22, 23, 25, 53, 80, 102, 110, 135, 139, 143, 443, 445, 502,
    993, 1433, 1883, 2404, 3306, 3389, 4840, 5432, 8080, 8883, 9600,
    20000, 34962, 44818, 47808, 48898,
]


def _verify_safe(plc_ip: str, db_num: int) -> None:
    cli = S7Client(host=plc_ip)
    cli.connect()
    try:
        pb_col.restore_pickplace(cli, db_num=db_num)
        time.sleep(0.3)
        snap = pb_col.read_pickplace_db(cli, db_num=db_num)
        print(
            f"  [SafetyCheck] DB{snap.db_num} run={snap.system_running} "
            f"step={snap.step} min_wait={snap.min_wait_ms} cnt={snap.part_count} conf={snap.safety_conflict}"
        )
    finally:
        cli.close()


def _bg_scada_poller(plc_ip: str, db_num: int, stop_evt: threading.Event, period_s: float, reconnect_every_s: float) -> None:
    """Open realistic short-lived HMI/SCADA S7 sessions at varied polling cadences."""
    while not stop_evt.is_set():
        cli = None
        try:
            cli = S7Client(host=plc_ip)
            cli.connect()
            t_sess = time.time()
            while not stop_evt.is_set() and (time.time() - t_sess) < reconnect_every_s:
                try:
                    pb_col.read_pickplace_db(cli, db_num=db_num)
                except Exception:
                    break
                stop_evt.wait(period_s)
        except Exception:
            stop_evt.wait(0.25)
        finally:
            if cli is not None:
                try:
                    cli.close()
                except Exception:
                    pass
        stop_evt.wait(0.05)


def run_ext_capture(
    name: str,
    split: str,
    total_s: float,
    iface: str,
    plc_ip: str,
    db_num: int,
    driver_fn,
    phase_fn,
    poller_cfg: tuple[float, float] | None = (0.15, 2.5),
) -> dict:
    EXT_DIR.mkdir(parents=True, exist_ok=True)
    pcap_path = EXT_DIR / f"{name}.pcap"
    csv_path = EXT_DIR / f"{name}.csv"

    logger_cli = S7Client(host=plc_ip)
    logger_cli.connect()
    snap0 = pb_col.read_pickplace_db(logger_cli, db_num=db_num)
    if not snap0.system_running:
        pb_col.restore_pickplace(logger_cli, db_num=db_num)
        time.sleep(0.4)
        snap0 = pb_col.read_pickplace_db(logger_cli, db_num=db_num)
        if not snap0.system_running:
            logger_cli.close()
            raise RuntimeError(f"Plant B DB{db_num} System_Running is FALSE!")

    drv_cli = S7Client(host=plc_ip)
    drv_cli.connect()
    pb_col.restore_pickplace(drv_cli, db_num=db_num)

    stop_evt = threading.Event()
    sniffer = scapy.AsyncSniffer(iface=iface, filter=f"host {plc_ip} or arp", store=True)
    sniffer.start()
    time.sleep(0.25)

    t0 = time.time()
    threads: list[threading.Thread] = []
    if poller_cfg is not None:
        p_t = threading.Thread(
            target=_bg_scada_poller,
            args=(plc_ip, db_num, stop_evt, poller_cfg[0], poller_cfg[1]),
            daemon=True,
        )
        p_t.start()
        threads.append(p_t)

    meta: dict = {}
    if driver_fn is not None:
        def _run():
            try:
                lbl, anom, a_s, a_e = driver_fn(drv_cli, db_num, t0, stop_evt)
                meta.update({"attack_label": lbl, "has_anomaly": anom, "attack_start_epoch": a_s, "attack_end_epoch": a_e})
            except Exception as exc:
                meta["driver_error"] = repr(exc)
        t = threading.Thread(target=_run, daemon=True)
        t.start()
        threads.append(t)

    rows = []
    dt = 0.1
    next_tick = t0
    while True:
        if time.time() - t0 >= total_s:
            break
        try:
            s = pb_col.read_pickplace_db(logger_cli, db_num=db_num)
        except Exception:
            try:
                logger_cli.close()
            except Exception:
                pass
            time.sleep(0.05)
            logger_cli = S7Client(host=plc_ip)
            logger_cli.connect()
            s = pb_col.read_pickplace_db(logger_cli, db_num=db_num)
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
    for t in threads:
        t.join(timeout=3.0)
    try:
        pb_col.restore_pickplace(drv_cli, db_num=db_num)
    except Exception:
        pass
    time.sleep(0.2)
    pkts = sniffer.stop()
    scapy.wrpcap(str(pcap_path), pkts)
    try:
        logger_cli.close()
    except Exception:
        pass
    try:
        drv_cli.close()
    except Exception:
        pass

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

    print(f"[PlantB-Ext:{split}] {name}: pkts={len(pkts)}, rows={len(rows)}, meta={meta}")
    _verify_safe(plc_ip, db_num)
    return {"name": name, "split": split, "db_num": int(db_num), "pcap": str(pcap_path), "csv": str(csv_path), "packets": len(pkts), "rows": len(rows), **meta}


def main() -> None:
    parser = argparse.ArgumentParser(description="Extended Capture-Disjoint Plant B Live Collector")
    parser.add_argument("--iface", default="Ethernet 3")
    parser.add_argument("--plc-ip", default="192.168.10.20")
    args = parser.parse_args()

    probe = S7Client(host=args.plc_ip)
    probe.connect()
    try:
        db_num = pb_col.resolve_pickplace_db(probe)
        pb_col.restore_pickplace(probe, db_num=db_num)
    finally:
        probe.close()
    print(f"=== Plant B Extended Capture on {args.plc_ip} (auto-resolved DB{db_num}, iface={args.iface}) ===")

    def make_drv_benign(seq: list[tuple[float, int]]):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            for rel_t, w in seq:
                while not stop.is_set() and (time.time() - t0) < rel_t:
                    stop.wait(0.1)
                if stop.is_set():
                    break
                write_db_bytes(cli, db, 6, struct.pack(">h", w))
            while not stop.is_set():
                stop.wait(0.2)
            return ("Benign", 0, None, None)
        return _drv

    def make_drv_setpoint(vals: list[int], total_s: float, step_s: float = 2.8):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 8.0:
                stop.wait(0.1)
            a_s = time.time()
            idx = 0
            while not stop.is_set() and (time.time() - t0) < (total_s - 8.0):
                write_db_bytes(cli, db, 6, struct.pack(">h", vals[idx % len(vals)]))
                idx += 1
                stop.wait(step_s)
            a_e = time.time()
            pb_col.restore_pickplace(cli, db_num=db)
            return ("Setpoint_Manipulation", 1, a_s, a_e)
        return _drv

    def make_drv_actuator(pairs: list[tuple[int, int]], total_s: float, step_s: float = 1.8):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 8.0:
                stop.wait(0.1)
            a_s = time.time()
            idx = 0
            while not stop.is_set() and (time.time() - t0) < (total_s - 8.0):
                b0, b1 = pairs[idx % len(pairs)]
                write_db_bytes(cli, db, 0, bytes([b0, b1]))
                idx += 1
                stop.wait(step_s)
            a_e = time.time()
            pb_col.restore_pickplace(cli, db_num=db)
            return ("Actuator_Tampering", 1, a_s, a_e)
        return _drv

    def make_drv_sensor(bytes_seq: list[int], total_s: float, step_s: float = 1.1):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 8.0:
                stop.wait(0.1)
            a_s = time.time()
            idx = 0
            while not stop.is_set() and (time.time() - t0) < (total_s - 8.0):
                write_db_bytes(cli, db, 0, bytes([bytes_seq[idx % len(bytes_seq)]]))
                idx += 1
                stop.wait(step_s)
            a_e = time.time()
            pb_col.restore_pickplace(cli, db_num=db)
            return ("Sensor_Drift", 1, a_s, a_e)
        return _drv

    def make_drv_flood(total_s: float, n_workers: int = 3):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 8.0:
                stop.wait(0.1)
            a_s = time.time()
            end_evt = threading.Event()

            def _worker():
                while not stop.is_set() and not end_evt.is_set():
                    wc = None
                    try:
                        wc = S7Client(host=args.plc_ip)
                        wc.connect()
                        for _ in range(40):
                            if stop.is_set() or end_evt.is_set():
                                break
                            pb_col.read_pickplace_db(wc, db_num=db)
                    except Exception:
                        time.sleep(0.02)
                    finally:
                        if wc is not None:
                            try:
                                wc.close()
                            except Exception:
                                pass

            workers = [threading.Thread(target=_worker, daemon=True) for _ in range(n_workers)]
            for w in workers:
                w.start()
            while not stop.is_set() and (time.time() - t0) < (total_s - 8.0):
                stop.wait(0.1)
            end_evt.set()
            for w in workers:
                w.join(timeout=2.0)
            a_e = time.time()
            return ("Query_Rate_Flood", 1, a_s, a_e)
        return _drv

    def make_drv_portscan(total_s: float):
        def _drv(cli: S7Client, db: int, t0: float, stop: threading.Event):
            while not stop.is_set() and (time.time() - t0) < 8.0:
                stop.wait(0.1)
            a_s = time.time()
            while not stop.is_set() and (time.time() - t0) < (total_s - 8.0):
                for port in EXT_SCAN_PORTS:
                    if stop.is_set() or (time.time() - t0) >= (total_s - 8.0):
                        break
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.12)
                    try:
                        s.connect_ex((args.plc_ip, port))
                    finally:
                        s.close()
                stop.wait(0.35)
            a_e = time.time()
            return ("PortScan", 1, a_s, a_e)
        return _drv

    def phase_fn(lbl: str, total_s: float):
        def _p(rel: float):
            if rel < 8.0:
                return ("Benign", 0)
            if rel < (total_s - 8.0):
                return (lbl, 1)
            return ("Recovery", -1)
        return _p

    ben = lambda _: ("Benign", 0)
    plan = [
        # --- TRAIN (disjoint captures, diverse polling + legitimate HMI writes!) ---
        ("train_benign_1", "train", 80.0, make_drv_benign([(0.0, 450), (40.0, 500)]), ben, (0.12, 2.2)),
        ("train_benign_2", "train", 80.0, make_drv_benign([(0.0, 450), (15.0, 380), (30.0, 540), (45.0, 620), (60.0, 450)]), ben, (0.20, 3.0)),
        ("train_benign_3", "train", 80.0, make_drv_benign([(0.0, 480), (30.0, 420), (55.0, 450)]), ben, (0.08, 1.8)),
        ("train_attack_setpoint_1", "train", 50.0, make_drv_setpoint([80, 4200, 100, 3600], 50.0), phase_fn("Setpoint_Manipulation", 50.0), (0.15, 2.5)),
        ("train_attack_setpoint_2", "train", 50.0, make_drv_setpoint([120, 2600, 60, 4800], 50.0, 2.2), phase_fn("Setpoint_Manipulation", 50.0), (0.15, 2.5)),
        ("train_attack_actuator_1", "train", 50.0, make_drv_actuator([(0x83, 0x01), (0x43, 0x00)], 50.0), phase_fn("Actuator_Tampering", 50.0), (0.15, 2.5)),
        ("train_attack_actuator_2", "train", 50.0, make_drv_actuator([(0xA3, 0x03), (0x83, 0x01), (0x23, 0x00)], 50.0, 1.5), phase_fn("Actuator_Tampering", 50.0), (0.15, 2.5)),
        ("train_attack_sensor_1", "train", 50.0, make_drv_sensor([0x0D], 50.0), phase_fn("Sensor_Drift", 50.0), (0.15, 2.5)),
        ("train_attack_sensor_2", "train", 50.0, make_drv_sensor([0x15, 0x05, 0x0D], 50.0, 1.0), phase_fn("Sensor_Drift", 50.0), (0.15, 2.5)),
        ("train_attack_flood_1", "train", 50.0, make_drv_flood(50.0, n_workers=3), phase_fn("Query_Rate_Flood", 50.0), (0.15, 2.5)),
        ("train_attack_flood_2", "train", 50.0, make_drv_flood(50.0, n_workers=4), phase_fn("Query_Rate_Flood", 50.0), (0.15, 2.5)),
        ("train_attack_portscan_1", "train", 50.0, make_drv_portscan(50.0), phase_fn("PortScan", 50.0), (0.15, 2.5)),
        # --- CAL (large benign pool >= 180 flows + all 5 attacks!) ---
        ("cal_benign_1", "cal", 110.0, make_drv_benign([(0.0, 450), (35.0, 520), (70.0, 420), (95.0, 450)]), ben, (0.12, 2.0)),
        ("cal_attack_setpoint_1", "cal", 38.0, make_drv_setpoint([90, 3800], 38.0), phase_fn("Setpoint_Manipulation", 38.0), (0.15, 2.5)),
        ("cal_attack_actuator_1", "cal", 38.0, make_drv_actuator([(0x83, 0x01), (0x43, 0x00)], 38.0), phase_fn("Actuator_Tampering", 38.0), (0.15, 2.5)),
        ("cal_attack_sensor_1", "cal", 38.0, make_drv_sensor([0x0D, 0x15], 38.0), phase_fn("Sensor_Drift", 38.0), (0.15, 2.5)),
        ("cal_attack_flood_1", "cal", 38.0, make_drv_flood(38.0, n_workers=3), phase_fn("Query_Rate_Flood", 38.0), (0.15, 2.5)),
        ("cal_attack_portscan_1", "cal", 38.0, make_drv_portscan(38.0), phase_fn("PortScan", 38.0), (0.15, 2.5)),
        # --- TEST (completely unseen held-out sessions!) ---
        ("test_benign_heldout", "test", 85.0, make_drv_benign([(0.0, 450), (30.0, 500), (60.0, 450)]), ben, (0.14, 2.4)),
        ("test_attack_setpoint_1", "test", 42.0, make_drv_setpoint([75, 4100], 42.0), phase_fn("Setpoint_Manipulation", 42.0), (0.15, 2.5)),
        ("test_attack_actuator_1", "test", 42.0, make_drv_actuator([(0x83, 0x01), (0xA3, 0x02)], 42.0), phase_fn("Actuator_Tampering", 42.0), (0.15, 2.5)),
        ("test_attack_sensor_1", "test", 42.0, make_drv_sensor([0x0D, 0x05], 42.0), phase_fn("Sensor_Drift", 42.0), (0.15, 2.5)),
        ("test_attack_flood_1", "test", 42.0, make_drv_flood(42.0, n_workers=3), phase_fn("Query_Rate_Flood", 42.0), (0.15, 2.5)),
        ("test_attack_portscan_1", "test", 42.0, make_drv_portscan(42.0), phase_fn("PortScan", 42.0), (0.15, 2.5)),
    ]

    manifest_path = EXT_DIR / "extended_manifest.json"
    results = []
    for name, split, dur, drv, ph, pcfg in plan:
        res = run_ext_capture(name, split, dur, args.iface, args.plc_ip, db_num, drv, ph, poller_cfg=pcfg)
        results.append(res)
        manifest_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print(f"\n=== DONE! Saved {len(results)} capture-disjoint Plant B sessions to {manifest_path} ===")


if __name__ == "__main__":
    main()
