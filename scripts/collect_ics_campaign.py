"""Extended (~49 min) Multi-Regime Synchronized ICS Dataset Collection Campaign.

Collects capture-disjoint Train (~34 min) and Held-Out Evaluation (~15 min)
datasets into ``data/datasets/ics_level_control_v2/{train,eval_heldout}/``.

Addresses every data gap identified in Stage 3 ablation:
1. Full-range Benign sweeps (1.8V - 8.2V) + realistic Discharge_Valve load shifts
   while the S7-1500 PI controller compensates naturally.
2. Multi-intensity Setpoint_Manipulation, Actuator_Tampering, and subtle-to-strong
   Sensor_Drift (both positive and negative bias).
3. Multi-rate Query_Rate_Flood and ICS PortScan + S7comm Userdata SZL probes
   (safe non-disruptive cyber reconnaissance).
4. Incremental manifest saving after every scenario chunk to keep RAM bounded.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Callable

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from scripts.collect_ics_dataset import (  # noqa: E402
    OFF_DISCHARGE_VALVE_CMD,
    OFF_FILL_VALVE_CMD,
    OFF_FLOW_BIAS,
    OFF_LEVEL_BIAS,
    OFF_SETPOINT_V,
    S7Client,
    run_scenario,
)

DEFAULT_CAMPAIGN_DIR = BASE_DIR / "data" / "datasets" / "ics_level_control_v2"

SCAN_PORTS = [
    21, 22, 23, 25, 53, 80, 102, 110, 135, 139, 443, 445,
    502, 1433, 1883, 3306, 3389, 4840, 5432, 8080, 8883, 20000, 44818, 47808,
]


def _save_manifest(out_dir: Path, iface: str, plc_ip: str, hz: float, results: list[dict]) -> None:
    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "iface": iface,
        "plc_ip": plc_ip,
        "sample_hz": hz,
        "scenarios": results,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def _fault_phase(label: str, total_s: float, pre_s: float, post_s: float) -> Callable[[float], tuple[str, int]]:
    def _fn(rel: float) -> tuple[str, int]:
        if rel < pre_s:
            return ("Benign", 0)
        if rel < (total_s - post_s):
            return (label, 1)
        return ("Recovery", -1)
    return _fn


def _make_setpoint_sweep_driver(steps: list[tuple[float, float]]):
    def _drv(cli: S7Client, t0: float, stop: threading.Event):
        cli.set_overrides(override_setpoint=True, override_valves=False)
        for rel_t, sp in steps:
            while not stop.is_set() and (time.time() - t0) < rel_t:
                stop.wait(0.1)
            if stop.is_set():
                break
            cli.write_real(OFF_SETPOINT_V, sp)
        while not stop.is_set():
            stop.wait(0.2)
        return ("Benign", 0, None, None)
    return _drv


def _make_discharge_load_driver(steps: list[tuple[float, float]], setpoint_v: float):
    def _drv(cli: S7Client, t0: float, stop: threading.Event):
        # Keep Override_Valves=False so PI continues regulating Fill_Valve naturally
        cli.set_overrides(override_setpoint=True, override_valves=False)
        cli.write_real(OFF_SETPOINT_V, setpoint_v)
        for rel_t, dis in steps:
            while not stop.is_set() and (time.time() - t0) < rel_t:
                stop.wait(0.1)
            if stop.is_set():
                break
            cli.write_real(OFF_DISCHARGE_VALVE_CMD, dis)
        while not stop.is_set():
            stop.wait(0.2)
        return ("Benign", 0, None, None)
    return _drv


def _make_setpoint_attack_driver(total_s: float, pre_s: float, post_s: float, targets: list[float], hold_s: float):
    def _drv(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + total_s - post_s
        cli.set_overrides(override_setpoint=True, override_valves=False)
        idx = 0
        while not stop.is_set() and time.time() < a_end_target:
            cli.write_real(OFF_SETPOINT_V, targets[idx % len(targets)])
            idx += 1
            step_end = min(a_end_target, time.time() + hold_s)
            while not stop.is_set() and time.time() < step_end:
                stop.wait(0.1)
        a_end = time.time()
        cli.restore_normal()
        return ("Setpoint_Manipulation", 1, a_start, a_end)
    return _drv


def _make_actuator_attack_driver(total_s: float, pre_s: float, post_s: float, modes: list[tuple[float, float]], hold_s: float):
    def _drv(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + total_s - post_s
        cli.set_overrides(override_setpoint=False, override_valves=True)
        idx = 0
        while not stop.is_set() and time.time() < a_end_target:
            fill_cmd, dis_cmd = modes[idx % len(modes)]
            cli.write_real(OFF_FILL_VALVE_CMD, fill_cmd)
            cli.write_real(OFF_DISCHARGE_VALVE_CMD, dis_cmd)
            idx += 1
            step_end = min(a_end_target, time.time() + hold_s)
            while not stop.is_set() and time.time() < step_end:
                stop.wait(0.1)
        a_end = time.time()
        cli.restore_normal()
        return ("Actuator_Tampering", 1, a_start, a_end)
    return _drv


def _make_sensor_drift_driver(
    total_s: float,
    pre_s: float,
    post_s: float,
    lvl_start: float,
    lvl_end: float,
    flow_start: float,
    flow_end: float,
):
    def _drv(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + total_s - post_s
        span = max(1.0, a_end_target - a_start)
        while not stop.is_set() and time.time() < a_end_target:
            frac = min(1.0, (time.time() - a_start) / span)
            cli.write_real(OFF_LEVEL_BIAS, lvl_start + (lvl_end - lvl_start) * frac)
            cli.write_real(OFF_FLOW_BIAS, flow_start + (flow_end - flow_start) * frac)
            stop.wait(0.25)
        a_end = time.time()
        cli.restore_normal()
        return ("Sensor_Drift", 1, a_start, a_end)
    return _drv


def _make_query_flood_driver(plc_ip: str, total_s: float, pre_s: float, post_s: float, n_workers: int, sleep_s: float):
    def _drv(_cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + total_s - post_s

        def _worker() -> None:
            fc = S7Client(host=plc_ip)
            try:
                fc.connect()
                while not stop.is_set() and time.time() < a_end_target:
                    fc.read_db1()
                    if sleep_s > 0:
                        time.sleep(sleep_s)
            except Exception:
                pass
            finally:
                fc.close()

        workers = [threading.Thread(target=_worker, daemon=True) for _ in range(n_workers)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=max(1.0, a_end_target - time.time() + 2.0))
        a_end = time.time()
        return ("Query_Rate_Flood", 1, a_start, a_end)
    return _drv


def _make_portscan_szl_driver(plc_ip: str, total_s: float, pre_s: float, post_s: float):
    def _drv(_cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + total_s - post_s
        szl_req = bytes.fromhex("0300002102f080320700000002000800080001120411440100ff090004001c0000")

        while not stop.is_set() and time.time() < a_end_target:
            # Sweep IT/OT ports with short non-blocking connect_ex
            for port in SCAN_PORTS:
                if stop.is_set() or time.time() >= a_end_target:
                    break
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.05)
                try:
                    sock.connect_ex((plc_ip, port))
                except OSError:
                    pass
                finally:
                    sock.close()
            # Also send safe S7comm Userdata SZL (0x07) diagnostic probe
            try:
                s7 = socket.create_connection((plc_ip, 102), timeout=1.0)
                s7.sendall(bytes.fromhex("0300001611e00000000100c1020100c2020101c0010a"))
                s7.recv(1024)
                s7.sendall(bytes.fromhex("0300001902f08032010000000100080000f0000001000101e0"))
                s7.recv(1024)
                s7.sendall(szl_req)
                s7.recv(1024)
                s7.close()
            except OSError:
                pass
            stop.wait(0.15)

        a_end = time.time()
        return ("PortScan", 1, a_start, a_end)
    return _drv


def build_split_specs(plc_ip: str, scale: float) -> tuple[list[tuple], list[tuple]]:
    s = float(scale)

    def _d(sec: float) -> float:
        return max(30.0, sec * s)

    train_specs = [
        ("benign_steady_mid", _d(180), None, lambda _r: ("Benign", 0)),
        (
            "benign_full_sweep_1",
            _d(240),
            _make_setpoint_sweep_driver([
                (0.0, 2.0), (_d(40), 3.6), (_d(80), 5.4), (_d(120), 7.2), (_d(160), 8.2), (_d(200), 4.8),
            ]),
            lambda _r: ("Benign", 0),
        ),
        (
            "benign_discharge_load",
            _d(240),
            _make_discharge_load_driver([
                (0.0, 2.5), (_d(40), 1.6), (_d(90), 3.4), (_d(145), 2.0), (_d(195), 2.5),
            ], setpoint_v=5.0),
            lambda _r: ("Benign", 0),
        ),
        (
            "benign_dynamic_steps",
            _d(180),
            _make_setpoint_sweep_driver([
                (0.0, 4.0), (_d(35), 6.2), (_d(75), 3.0), (_d(115), 5.6), (_d(150), 4.8),
            ]),
            lambda _r: ("Benign", 0),
        ),
        (
            "attack_setpoint_moderate",
            _d(150),
            _make_setpoint_attack_driver(_d(150), _d(20), _d(30), [7.8, 2.0, 8.4, 1.6], _d(14)),
            _fault_phase("Setpoint_Manipulation", _d(150), _d(20), _d(30)),
        ),
        (
            "attack_setpoint_extreme",
            _d(150),
            _make_setpoint_attack_driver(_d(150), _d(20), _d(30), [9.5, 0.7, 9.6, 0.8], _d(10)),
            _fault_phase("Setpoint_Manipulation", _d(150), _d(20), _d(30)),
        ),
        (
            "attack_actuator_conflict",
            _d(150),
            _make_actuator_attack_driver(_d(150), _d(20), _d(30), [(10.0, 0.0), (0.0, 10.0), (9.5, 9.5)], _d(14)),
            _fault_phase("Actuator_Tampering", _d(150), _d(20), _d(30)),
        ),
        (
            "attack_actuator_subtle",
            _d(150),
            _make_actuator_attack_driver(_d(150), _d(20), _d(30), [(6.8, 0.5), (1.2, 6.8), (7.5, 7.5)], _d(14)),
            _fault_phase("Actuator_Tampering", _d(150), _d(20), _d(30)),
        ),
        (
            "attack_sensor_drift_pos",
            _d(150),
            _make_sensor_drift_driver(_d(150), _d(20), _d(30), 0.4, 2.8, -0.3, -1.5),
            _fault_phase("Sensor_Drift", _d(150), _d(20), _d(30)),
        ),
        (
            "attack_sensor_drift_neg",
            _d(150),
            _make_sensor_drift_driver(_d(150), _d(20), _d(30), -0.4, -2.4, 0.4, 1.6),
            _fault_phase("Sensor_Drift", _d(150), _d(20), _d(30)),
        ),
        (
            "attack_query_flood_train",
            _d(120),
            _make_query_flood_driver(plc_ip, _d(120), _d(20), _d(20), n_workers=2, sleep_s=0.008),
            _fault_phase("Query_Rate_Flood", _d(120), _d(20), _d(20)),
        ),
        (
            "attack_portscan_train",
            _d(90),
            _make_portscan_szl_driver(plc_ip, _d(90), _d(20), _d(15)),
            _fault_phase("PortScan", _d(90), _d(20), _d(15)),
        ),
    ]

    eval_specs = [
        ("eval_benign_steady", _d(120), None, lambda _r: ("Benign", 0)),
        (
            "eval_benign_full_sweep",
            _d(180),
            _make_setpoint_sweep_driver([
                (0.0, 2.4), (_d(35), 4.6), (_d(70), 7.6), (_d(110), 3.0), (_d(145), 6.4), (_d(165), 4.8),
            ]),
            lambda _r: ("Benign", 0),
        ),
        (
            "eval_benign_discharge_load",
            _d(120),
            _make_discharge_load_driver([
                (0.0, 2.5), (_d(25), 1.8), (_d(60), 3.2), (_d(95), 2.5),
            ], setpoint_v=4.8),
            lambda _r: ("Benign", 0),
        ),
        (
            "eval_setpoint_jump",
            _d(120),
            _make_setpoint_attack_driver(_d(120), _d(20), _d(20), [8.8, 1.2, 9.2, 1.0], _d(12)),
            _fault_phase("Setpoint_Manipulation", _d(120), _d(20), _d(20)),
        ),
        (
            "eval_actuator_tampering",
            _d(120),
            _make_actuator_attack_driver(_d(120), _d(20), _d(20), [(8.8, 0.3), (0.3, 8.8), (8.2, 8.2)], _d(12)),
            _fault_phase("Actuator_Tampering", _d(120), _d(20), _d(20)),
        ),
        (
            "eval_sensor_drift",
            _d(120),
            _make_sensor_drift_driver(_d(120), _d(20), _d(20), 0.5, 2.3, -0.35, -1.2),
            _fault_phase("Sensor_Drift", _d(120), _d(20), _d(20)),
        ),
        (
            "eval_query_flood",
            _d(100),
            _make_query_flood_driver(plc_ip, _d(100), _d(20), _d(15), n_workers=2, sleep_s=0.011),
            _fault_phase("Query_Rate_Flood", _d(100), _d(20), _d(15)),
        ),
        (
            "eval_portscan",
            _d(80),
            _make_portscan_szl_driver(plc_ip, _d(80), _d(20), _d(15)),
            _fault_phase("PortScan", _d(80), _d(20), _d(15)),
        ),
    ]
    return train_specs, eval_specs


def main() -> None:
    parser = argparse.ArgumentParser(description="Run extended multi-regime ICS data collection campaign")
    parser.add_argument("--iface", default="Ethernet 3")
    parser.add_argument("--plc-ip", default="192.168.10.1")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_CAMPAIGN_DIR)
    parser.add_argument("--hz", type=float, default=10.0)
    parser.add_argument("--scale", type=float, default=1.0, help="Duration scale factor (1.0 ~= 50 min)")
    parser.add_argument("--pause-s", type=float, default=10.0, help="Settle pause between chunks")
    args = parser.parse_args()

    train_specs, eval_specs = build_split_specs(args.plc_ip, args.scale)
    total_s = sum(s[1] for s in train_specs + eval_specs) + args.pause_s * (len(train_specs) + len(eval_specs) - 1)
    print(f"Campaign starting: {len(train_specs)} train + {len(eval_specs)} eval chunks | est. {total_s/60.0:.1f} min")

    for split_name, specs in [("train", train_specs), ("eval_heldout", eval_specs)]:
        split_dir = args.out_dir / split_name
        split_dir.mkdir(parents=True, exist_ok=True)
        results: list[dict] = []
        for idx, (name, dur, drv, ph) in enumerate(specs, start=1):
            print(f"\n=== [{split_name} {idx}/{len(specs)}] {name} ({dur:.0f}s) ===")
            res = run_scenario(
                name=name,
                total_sec=dur,
                iface=args.iface,
                plc_ip=args.plc_ip,
                out_dir=split_dir,
                sample_hz=args.hz,
                driver_fn=drv,
                phase_fn=ph,
            )
            results.append(res)
            _save_manifest(split_dir, args.iface, args.plc_ip, args.hz, results)
            if not (split_name == "eval_heldout" and idx == len(specs)):
                time.sleep(args.pause_s)

    print(f"\nCampaign complete! Output saved under {args.out_dir}")


if __name__ == "__main__":
    main()
