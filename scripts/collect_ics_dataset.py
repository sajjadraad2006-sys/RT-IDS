"""Stage 2: Synchronized ICS Network (PCAP) + Physical Telemetry (CSV) Collector.

Captures live S7comm traffic on ``Siemens PLCSIM Virtual Ethernet Adapter``
(``Ethernet 3``) simultaneously with 10 Hz S7-1500 ``DB_LevelCtrl`` (DB1)
process telemetry, and executes controlled, labeled operational & network
anomaly scenarios for CyberGuard Stage 3 training and ablation evaluation.
"""
from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from typing import Callable

import scapy.all as scapy

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = BASE_DIR / "data" / "datasets" / "ics_level_control"

# DB1 (DB_LevelCtrl, Non-Optimized) byte layout verified on S7-1500:
#   0.0: System_Running (Bool), 0.1: Override_Setpoint (Bool), 0.2: Override_Valves (Bool)
#   2..53: 11 REALs + 2 DINTs (big-endian)
DB1_TOTAL_BYTES = 54
OFF_FLAGS = 0
OFF_SETPOINT_V = 2
OFF_LEVEL_V = 6
OFF_FLOW_V = 10
OFF_LEVEL_BIAS = 14
OFF_FLOW_BIAS = 18
OFF_FILL_VALVE_CMD = 22
OFF_DISCHARGE_VALVE_CMD = 26

CSV_COLUMNS = [
    "timestamp_epoch",
    "timestamp_iso",
    "rel_time_s",
    "scenario",
    "label",
    "is_anomaly",
    "Level",
    "Flow",
    "Fill_Valve",
    "Discharge_Valve",
    "Setpoint",
    "System_Running",
    "Override_Setpoint",
    "Override_Valves",
    "Level_Bias",
    "Flow_Bias",
    "Kp",
    "Ki",
    "Integral_Term",
    "Error",
    "Setpoint_cm",
    "Level_cm",
]


@dataclass
class DB1Snapshot:
    """Decoded snapshot of DB_LevelCtrl (DB1)."""

    timestamp_epoch: float
    system_running: bool
    override_setpoint: bool
    override_valves: bool
    setpoint_v: float
    level_v: float
    flow_v: float
    level_bias: float
    flow_bias: float
    fill_valve_cmd: float
    discharge_valve_cmd: float
    kp: float
    ki: float
    integral_term: float
    error: float
    setpoint_cm: int
    level_cm: int


class S7Client:
    """Minimal pure-Python S7comm TCP/102 client for S7-1500 DB1 read/write."""

    def __init__(self, host: str = "192.168.10.1", port: int = 102, timeout: float = 3.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._seq = 1
        self._lock = threading.Lock()

    def connect(self) -> None:
        self.close()
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # COTP CR: src TSAP 0x0100, dst TSAP 0x0101 (S7-1500 rack 0 slot 1)
        cotp_cr = bytes.fromhex("0300001611e00000000100c1020100c2020101c0010a")
        sock.sendall(cotp_cr)
        cc = self._recv_tpkt(sock)
        if len(cc) < 6 or cc[5] != 0xD0:
            sock.close()
            raise ConnectionError(f"Unexpected COTP response: {cc.hex()}")
        # S7 Setup Communication
        s7_setup = bytes.fromhex("0300001902f08032010000000100080000f0000001000101e0")
        sock.sendall(s7_setup)
        sr = self._recv_tpkt(sock)
        if len(sr) < 19 or sr[7] != 0x32:
            sock.close()
            raise ConnectionError(f"Unexpected S7 setup response: {sr.hex()}")
        self._sock = sock
        self._seq = 2

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("S7 socket closed by peer")
            buf.extend(chunk)
        return bytes(buf)

    def _recv_tpkt(self, sock: socket.socket) -> bytes:
        hdr = self._recv_exact(sock, 4)
        total_len = struct.unpack("!H", hdr[2:4])[0]
        if total_len < 4:
            raise ConnectionError(f"Invalid TPKT length: {total_len}")
        body = self._recv_exact(sock, total_len - 4)
        return hdr + body

    def _next_seq(self) -> int:
        self._seq = (self._seq + 1) & 0xFFFF
        if self._seq == 0:
            self._seq = 1
        return self._seq

    def read_db1(self) -> DB1Snapshot:
        with self._lock:
            if self._sock is None:
                self.connect()
            assert self._sock is not None
            seq = self._next_seq()
            param = (
                bytes([0x04, 0x01, 0x12, 0x0A, 0x10, 0x02])
                + struct.pack(">HH", DB1_TOTAL_BYTES, 1)
                + bytes([0x84, 0x00, 0x00, 0x00])
            )
            s7_hdr = struct.pack(">BBHHHH", 0x32, 0x01, 0x0000, seq, len(param), 0)
            tpkt_cotp = struct.pack(">BBH", 0x03, 0x00, 7 + len(s7_hdr) + len(param)) + bytes([0x02, 0xF0, 0x80])
            self._sock.sendall(tpkt_cotp + s7_hdr + param)
            resp = self._recv_tpkt(self._sock)
            ts = time.time()

        if len(resp) < 25 + DB1_TOTAL_BYTES or resp[21] != 0xFF:
            raise RuntimeError(f"S7 Read DB1 failed (len={len(resp)}, ret={hex(resp[21]) if len(resp) > 21 else None})")
        data = resp[25 : 25 + DB1_TOTAL_BYTES]
        flags = data[0]
        vals = struct.unpack(">11f2i", data[2:54])
        return DB1Snapshot(
            timestamp_epoch=ts,
            system_running=bool(flags & 0x01),
            override_setpoint=bool(flags & 0x02),
            override_valves=bool(flags & 0x04),
            setpoint_v=float(vals[0]),
            level_v=float(vals[1]),
            flow_v=float(vals[2]),
            level_bias=float(vals[3]),
            flow_bias=float(vals[4]),
            fill_valve_cmd=float(vals[5]),
            discharge_valve_cmd=float(vals[6]),
            kp=float(vals[7]),
            ki=float(vals[8]),
            integral_term=float(vals[9]),
            error=float(vals[10]),
            setpoint_cm=int(vals[11]),
            level_cm=int(vals[12]),
        )

    def write_db1_bytes(self, start_byte: int, payload_bytes: bytes) -> None:
        with self._lock:
            if self._sock is None:
                self.connect()
            assert self._sock is not None
            seq = self._next_seq()
            n = len(payload_bytes)
            bit_addr = start_byte * 8
            param = (
                bytes([0x05, 0x01, 0x12, 0x0A, 0x10, 0x02])
                + struct.pack(">HH", n, 1)
                + bytes([0x84])
                + bit_addr.to_bytes(3, "big")
            )
            data_item = bytes([0x00, 0x04]) + struct.pack(">H", n * 8) + payload_bytes
            if n % 2 == 1:
                data_item += b"\x00"
            s7_hdr = struct.pack(">BBHHHH", 0x32, 0x01, 0x0000, seq, len(param), len(data_item))
            tpkt_cotp = struct.pack(">BBH", 0x03, 0x00, 7 + len(s7_hdr) + len(param) + len(data_item)) + bytes(
                [0x02, 0xF0, 0x80]
            )
            self._sock.sendall(tpkt_cotp + s7_hdr + param + data_item)
            resp = self._recv_tpkt(self._sock)

        if len(resp) < 22 or resp[21] != 0xFF:
            raise RuntimeError(f"S7 Write DB1@{start_byte} failed: {resp.hex()}")

    def write_real(self, start_byte: int, value: float) -> None:
        self.write_db1_bytes(start_byte, struct.pack(">f", float(value)))

    def set_overrides(self, *, override_setpoint: bool, override_valves: bool, system_running: bool = True) -> None:
        byte0 = (1 if system_running else 0) | (2 if override_setpoint else 0) | (4 if override_valves else 0)
        self.write_db1_bytes(OFF_FLAGS, bytes([byte0]))

    def restore_normal(self) -> None:
        self.set_overrides(override_setpoint=False, override_valves=False, system_running=True)
        self.write_real(OFF_LEVEL_BIAS, 0.0)
        self.write_real(OFF_FLOW_BIAS, 0.0)
        self.write_real(OFF_DISCHARGE_VALVE_CMD, 2.5)


def _snapshot_to_row(
    snap: DB1Snapshot,
    t0: float,
    scenario: str,
    label: str,
    is_anomaly: int,
) -> list[object]:
    iso = datetime.fromtimestamp(snap.timestamp_epoch, tz=timezone.utc).isoformat()
    return [
        f"{snap.timestamp_epoch:.6f}",
        iso,
        f"{snap.timestamp_epoch - t0:.4f}",
        scenario,
        label,
        int(is_anomaly),
        f"{snap.level_v:.6f}",
        f"{snap.flow_v:.6f}",
        f"{snap.fill_valve_cmd:.6f}",
        f"{snap.discharge_valve_cmd:.6f}",
        f"{snap.setpoint_v:.6f}",
        int(snap.system_running),
        int(snap.override_setpoint),
        int(snap.override_valves),
        f"{snap.level_bias:.6f}",
        f"{snap.flow_bias:.6f}",
        f"{snap.kp:.4f}",
        f"{snap.ki:.4f}",
        f"{snap.integral_term:.6f}",
        f"{snap.error:.6f}",
        int(snap.setpoint_cm),
        int(snap.level_cm),
    ]


def run_scenario(
    *,
    name: str,
    total_sec: float,
    iface: str,
    plc_ip: str,
    out_dir: Path,
    sample_hz: float,
    driver_fn: Callable[[S7Client, float, threading.Event], tuple[str, int, float | None, float | None]] | None,
    phase_fn: Callable[[float], tuple[str, int]],
) -> dict:
    """Capture PCAP + synchronized 10 Hz CSV for a single scenario."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = out_dir / f"{name}.pcap"
    csv_path = out_dir / f"{name}.csv"

    logger_client = S7Client(host=plc_ip)
    logger_client.connect()
    snap0 = logger_client.read_db1()
    if not snap0.system_running:
        logger_client.close()
        raise RuntimeError(
            "PLC System_Running is FALSE! Press the green Start button in Factory I/O before collecting data."
        )

    driver_client = S7Client(host=plc_ip)
    driver_client.connect()
    driver_client.restore_normal()

    stop_evt = threading.Event()
    sniffer = scapy.AsyncSniffer(iface=iface, filter=f"host {plc_ip} or arp", store=True)
    sniffer.start()
    time.sleep(0.25)  # allow Npcap filter to bind cleanly

    t0 = time.time()
    driver_thread: threading.Thread | None = None
    driver_meta: dict[str, object] = {}

    def _run_driver() -> None:
        if driver_fn is None:
            return
        try:
            lbl, anom, a_start, a_end = driver_fn(driver_client, t0, stop_evt)
            driver_meta["attack_label"] = lbl
            driver_meta["has_anomaly"] = anom
            driver_meta["attack_start_epoch"] = a_start
            driver_meta["attack_end_epoch"] = a_end
        except Exception as exc:  # pragma: no cover - runtime safety
            driver_meta["driver_error"] = repr(exc)

    if driver_fn is not None:
        driver_thread = threading.Thread(target=_run_driver, daemon=True)
        driver_thread.start()

    dt = 1.0 / sample_hz
    rows: list[list[object]] = []
    try:
        next_tick = t0
        while True:
            now = time.time()
            elapsed = now - t0
            if elapsed >= total_sec:
                break
            snap = logger_client.read_db1()
            label, is_anom = phase_fn(snap.timestamp_epoch - t0)
            rows.append(_snapshot_to_row(snap, t0, name, label, is_anom))
            next_tick += dt
            sleep_for = next_tick - time.time()
            if sleep_for > 0:
                time.sleep(sleep_for)
    finally:
        stop_evt.set()
        if driver_thread is not None:
            driver_thread.join(timeout=5.0)
        try:
            driver_client.restore_normal()
        except Exception:
            pass
        time.sleep(0.25)
        pkts = sniffer.stop()
        logger_client.close()
        driver_client.close()

    scapy.wrpcap(str(pcap_path), pkts)
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(CSV_COLUMNS)
        writer.writerows(rows)

    info = {
        "scenario": name,
        "pcap": str(pcap_path),
        "csv": str(csv_path),
        "start_epoch": t0,
        "end_epoch": time.time(),
        "duration_s": round(time.time() - t0, 3),
        "packets_captured": len(pkts),
        "csv_rows": len(rows),
        **driver_meta,
    }
    print(
        f"[{name}] Done: {len(pkts)} packets -> {pcap_path.name} | "
        f"{len(rows)} telemetry rows -> {csv_path.name}"
    )
    return info


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 2 synchronized ICS dataset collector")
    parser.add_argument("--iface", default="Ethernet 3", help="Capture interface name")
    parser.add_argument("--plc-ip", default="192.168.10.1", help="S7-1500 PLCSIM Advanced IP")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Dataset output directory")
    parser.add_argument("--hz", type=float, default=10.0, help="Physical telemetry polling rate (Hz)")
    parser.add_argument("--quick", action="store_true", help="Shorter durations (~30-40s per scenario) for rapid testing")
    parser.add_argument("--scale", type=float, default=1.0, help="Duration scale multiplier (overrides --quick if != 1.0)")
    parser.add_argument("--variant", choices=["train", "eval"], default="train", help="Scenario parameter profile")
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=[
            "normal_steady",
            "normal_dynamic",
            "anomaly_setpoint_jump",
            "anomaly_actuator_tampering",
            "anomaly_sensor_drift",
            "anomaly_query_flood",
        ],
        help="Subset of scenarios to execute",
    )
    args = parser.parse_args()

    scale = 0.5 if args.quick else float(args.scale)
    d_steady = max(20.0, 60.0 * scale)
    d_dyn = max(30.0, 100.0 * scale)
    d_fault = max(35.0, 70.0 * scale)
    d_flood = max(30.0, 60.0 * scale)

    pre_s = 10.0 if args.quick else 15.0
    post_s = 10.0 if args.quick else 15.0

    def _drv_normal_dynamic(cli: S7Client, t0: float, stop: threading.Event):
        # Smooth, bounded normal operating setpoint changes across normal tank range (2.5V - 7.0V)
        if args.variant == "eval":
            steps = [(0.0, 4.2), (d_dyn * 0.20, 6.4), (d_dyn * 0.45, 3.2), (d_dyn * 0.70, 5.4), (d_dyn * 0.88, 4.8)]
        else:
            steps = [(0.0, 3.5), (d_dyn * 0.20, 6.8), (d_dyn * 0.45, 2.8), (d_dyn * 0.70, 5.6), (d_dyn * 0.88, 4.8)]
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

    def _drv_setpoint_jump(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + d_fault - post_s
        cli.set_overrides(override_setpoint=True, override_valves=False)
        targets = [8.6, 1.2, 8.9, 1.5] if args.variant == "eval" else [9.4, 0.7, 9.6, 0.8]
        idx = 0
        while not stop.is_set() and time.time() < a_end_target:
            cli.write_real(OFF_SETPOINT_V, targets[idx % len(targets)])
            idx += 1
            step_end = min(a_end_target, time.time() + (6.0 if args.quick else 10.0))
            while not stop.is_set() and time.time() < step_end:
                stop.wait(0.1)
        a_end = time.time()
        cli.restore_normal()
        return ("Setpoint_Manipulation", 1, a_start, a_end)

    def _drv_actuator_tampering(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + d_fault - post_s
        cli.set_overrides(override_setpoint=False, override_valves=True)
        if args.variant == "eval":
            modes = [(8.5, 0.5), (0.5, 8.5), (8.0, 8.0)]
        else:
            modes = [(10.0, 0.0), (0.0, 10.0), (9.5, 9.5)]
        idx = 0
        while not stop.is_set() and time.time() < a_end_target:
            fill_cmd, dis_cmd = modes[idx % len(modes)]
            cli.write_real(OFF_FILL_VALVE_CMD, fill_cmd)
            cli.write_real(OFF_DISCHARGE_VALVE_CMD, dis_cmd)
            idx += 1
            step_end = min(a_end_target, time.time() + (6.0 if args.quick else 12.0))
            while not stop.is_set() and time.time() < step_end:
                stop.wait(0.1)
        a_end = time.time()
        cli.restore_normal()
        return ("Actuator_Tampering", 1, a_start, a_end)

    def _drv_sensor_drift(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + d_fault - post_s
        span = max(1.0, a_end_target - a_start)
        while not stop.is_set() and time.time() < a_end_target:
            frac = min(1.0, (time.time() - a_start) / span)
            if args.variant == "eval":
                # Negative level spoof + positive flow spoof on held-out eval
                cli.write_real(OFF_LEVEL_BIAS, -0.6 - 2.0 * frac)
                cli.write_real(OFF_FLOW_BIAS, 0.6 + 1.4 * frac)
            else:
                cli.write_real(OFF_LEVEL_BIAS, 0.8 + 2.4 * frac)
                cli.write_real(OFF_FLOW_BIAS, -0.5 - 1.3 * frac)
            stop.wait(0.25)
        a_end = time.time()
        cli.restore_normal()
        return ("Sensor_Drift", 1, a_start, a_end)

    def _drv_query_flood(cli: S7Client, t0: float, stop: threading.Event):
        while not stop.is_set() and (time.time() - t0) < pre_s:
            stop.wait(0.1)
        a_start = time.time()
        a_end_target = t0 + d_flood - post_s
        flood_sleep = 0.012 if args.variant == "eval" else 0.008

        def _flood_worker() -> None:
            flood_cli = S7Client(host=args.plc_ip)
            try:
                flood_cli.connect()
                while not stop.is_set() and time.time() < a_end_target:
                    flood_cli.read_db1()
                    time.sleep(flood_sleep)
            except Exception:
                pass
            finally:
                flood_cli.close()

        workers = [threading.Thread(target=_flood_worker, daemon=True) for _ in range(2)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=max(1.0, a_end_target - time.time() + 2.0))
        a_end = time.time()
        return ("Query_Rate_Flood", 1, a_start, a_end)

    def _fault_phase(anom_label: str, dur: float) -> Callable[[float], tuple[str, int]]:
        def _fn(rel: float) -> tuple[str, int]:
            if rel < pre_s:
                return ("Benign", 0)
            if rel < (dur - post_s):
                return (anom_label, 1)
            return ("Recovery", -1)
        return _fn

    specs = {
        "normal_steady": (d_steady, None, lambda _rel: ("Benign", 0)),
        "normal_dynamic": (d_dyn, _drv_normal_dynamic, lambda _rel: ("Benign", 0)),
        "anomaly_setpoint_jump": (d_fault, _drv_setpoint_jump, _fault_phase("Setpoint_Manipulation", d_fault)),
        "anomaly_actuator_tampering": (d_fault, _drv_actuator_tampering, _fault_phase("Actuator_Tampering", d_fault)),
        "anomaly_sensor_drift": (d_fault, _drv_sensor_drift, _fault_phase("Sensor_Drift", d_fault)),
        "anomaly_query_flood": (d_flood, _drv_query_flood, _fault_phase("Query_Rate_Flood", d_flood)),
    }

    results = []
    for scen in args.scenarios:
        if scen not in specs:
            raise ValueError(f"Unknown scenario: {scen}")
        dur, drv, ph = specs[scen]
        print(f"=== Running scenario: {scen} ({dur:.0f}s) ===")
        res = run_scenario(
            name=scen,
            total_sec=dur,
            iface=args.iface,
            plc_ip=args.plc_ip,
            out_dir=args.out_dir,
            sample_hz=args.hz,
            driver_fn=drv,
            phase_fn=ph,
        )
        results.append(res)
        # Brief settle pause between scenarios so tank stabilizes back to normal
        if scen != args.scenarios[-1]:
            time.sleep(5.0 if args.quick else 10.0)

    manifest_path = args.out_dir / "manifest.json"
    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "iface": args.iface,
        "plc_ip": args.plc_ip,
        "sample_hz": args.hz,
        "scenarios": results,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"All scenarios complete. Manifest saved to {manifest_path}")


if __name__ == "__main__":
    main()
