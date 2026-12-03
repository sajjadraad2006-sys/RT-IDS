"""Live PLC Physical Twin Telemetry Bridge for CyberGuard CPS v4.

Reads real-time DB1 sensor/actuator state from the S7-1500 PLC (or accepts
direct sequential snapshots for deterministic tests) and feeds PhysicalTwinMonitor
so LiveFlowSniffer enriches live OT flows with real-time ``physical_residual_score``
and ``actuation_safety_conflict``.
"""
from __future__ import annotations

import collections
import logging
import os
from pathlib import Path
import socket
import struct
import threading
import time
from typing import Any, Callable, Optional

import numpy as np

from ..safety.physical_twin import PhysicalTwinMonitor

logger = logging.getLogger("cyberguard.detection.live_plc_bridge")

DB1_TOTAL_BYTES = 54
OFF_FLAGS = 0
OFF_SETPOINT_V = 2
OFF_LEVEL_V = 6
OFF_FLOW_V = 10
OFF_FILL_VALVE_CMD = 22
OFF_DISCHARGE_VALVE_CMD = 26


class S7DB1Reader:
    """Minimal synchronous S7comm TCP/102 DB1 reader (no Scapy dependency)."""

    def __init__(self, host: str = "192.168.10.1", port: int = 102, timeout: float = 1.5) -> None:
        self.host = str(host)
        self.port = int(port)
        self.timeout = float(timeout)
        self._sock: Optional[socket.socket] = None
        self._seq = 1

    def connect(self) -> None:
        self.close()
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        cotp_cr = bytes.fromhex("0300001611e00000000100c1020100c2020101c0010a")
        sock.sendall(cotp_cr)
        cc = self._recv_tpkt(sock)
        if len(cc) < 6 or cc[5] != 0xD0:
            sock.close()
            raise ConnectionError("Unexpected COTP response from PLC")
        s7_setup = bytes.fromhex("0300001902f08032010000000100080000f0000001000101e0")
        sock.sendall(s7_setup)
        sr = self._recv_tpkt(sock)
        if len(sr) < 19 or sr[7] != 0x32:
            sock.close()
            raise ConnectionError("Unexpected S7 Setup response from PLC")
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
                raise ConnectionError("PLC socket closed")
            buf.extend(chunk)
        return bytes(buf)

    def _recv_tpkt(self, sock: socket.socket) -> bytes:
        hdr = self._recv_exact(sock, 4)
        total = struct.unpack(">H", hdr[2:4])[0]
        if total < 4:
            raise ConnectionError("Malformed TPKT header")
        return hdr + self._recv_exact(sock, total - 4)

    def read_db1(self) -> dict[str, Any]:
        if self._sock is None:
            self.connect()
        assert self._sock is not None
        self._seq = (self._seq + 1) & 0xFFFF or 1
        # S7 Read Var item (12 bytes): [12 0A 10 02 <len:H> <db:H> 84 <addr3>]
        s7_item = struct.pack(">BBBBHHB", 0x12, 0x0A, 0x10, 0x02, DB1_TOTAL_BYTES, 1, 0x84) + b"\x00\x00\x00"
        s7_param = struct.pack(">BB", 0x04, 0x01) + s7_item
        s7_hdr = struct.pack(">BBHHHH", 0x32, 0x01, 0x0000, self._seq, len(s7_param), 0)
        cotp_dt = b"\x02\xf0\x80"
        pdu = cotp_dt + s7_hdr + s7_param
        pkt = struct.pack(">BBH", 0x03, 0x00, 4 + len(pdu)) + pdu
        self._sock.sendall(pkt)
        resp = self._recv_tpkt(self._sock)
        if len(resp) < 25 or resp[21] != 0xFF:
            raise RuntimeError("Invalid S7 DB1 read response")
        raw = resp[25 : 25 + DB1_TOTAL_BYTES]
        if len(raw) < DB1_TOTAL_BYTES:
            raise RuntimeError("Truncated S7 DB1 payload")
        flags = raw[OFF_FLAGS]
        return {
            "Level": float(struct.unpack(">f", raw[OFF_LEVEL_V : OFF_LEVEL_V + 4])[0]),
            "Flow": float(struct.unpack(">f", raw[OFF_FLOW_V : OFF_FLOW_V + 4])[0]),
            "Fill_Valve": float(struct.unpack(">f", raw[OFF_FILL_VALVE_CMD : OFF_FILL_VALVE_CMD + 4])[0]),
            "Discharge_Valve": float(struct.unpack(">f", raw[OFF_DISCHARGE_VALVE_CMD : OFF_DISCHARGE_VALVE_CMD + 4])[0]),
            "Setpoint": float(struct.unpack(">f", raw[OFF_SETPOINT_V : OFF_SETPOINT_V + 4])[0]),
            "System_Running": bool(flags & 0x01),
            "Override_Setpoint": bool(flags & 0x02),
            "Override_Valves": bool(flags & 0x04),
        }


class LivePhysicalTwinBridge:
    """Thread-safe 10 Hz PLC DB1 reader & PhysicalTwinMonitor scoring service."""

    def __init__(
        self,
        *,
        plc_host: str | None = None,
        poll_interval_sec: float = 0.1,
        score_window_sec: float = 2.0,
        staleness_sec: float = 3.5,
    ) -> None:
        self.plc_host = plc_host or os.getenv("CG_PLC_HOST", "192.168.10.1")
        self.poll_interval_sec = float(poll_interval_sec)
        self.score_window_sec = float(score_window_sec)
        self.staleness_sec = float(staleness_sec)

        self._lock = threading.Lock()
        self._running = False
        self._connected = False
        self._thread: Optional[threading.Thread] = None
        self._twin: Optional[PhysicalTwinMonitor] = None
        self._twin_path: Optional[str] = None
        self._reader = S7DB1Reader(host=self.plc_host)

        self._seq_buf: collections.deque[list[float]] = collections.deque(maxlen=40)
        self._score_hist: collections.deque[tuple[float, float, float]] = collections.deque(maxlen=80)
        self._latest_residual = 0.0
        self._latest_conflict = 0.0
        self._window_res_p90 = 0.0
        self._window_conf_p90 = 0.0
        self._latest_telemetry: dict[str, Any] = {}
        self._last_sample_ts = 0.0
        self._sample_count = 0
        self._last_error = ""

    def load_twin_from_bundle(self, bundle_dir: Path) -> bool:
        """Load ``physical_twin.pkl`` if the active bundle includes one."""
        twin_path = Path(bundle_dir) / "physical_twin.pkl"
        if not twin_path.exists():
            with self._lock:
                self._twin = None
                self._twin_path = None
            return False
        try:
            loaded = PhysicalTwinMonitor().load(twin_path)
            with self._lock:
                self._twin = loaded
                self._twin_path = str(twin_path)
                self._last_error = ""
            logger.info("Loaded PhysicalTwinMonitor from %s", twin_path)
            return True
        except Exception as exc:
            logger.warning("Failed loading physical_twin.pkl (%s): %s", twin_path, exc)
            with self._lock:
                self._last_error = str(exc)
            return False

    def feed_telemetry_row(
        self,
        level: float,
        flow: float,
        fill_valve: float,
        discharge_valve: float,
        setpoint: float,
        *,
        timestamp: float | None = None,
        system_running: bool = True,
        override_sp: bool = False,
        override_valves: bool = False,
    ) -> tuple[float, float]:
        """Push one sequential PLC state snapshot and compute current physical twin risk."""
        now = float(timestamp if timestamp is not None else time.time())
        row = [float(level), float(flow), float(fill_valve), float(discharge_valve), float(setpoint)]
        with self._lock:
            self._seq_buf.append(row)
            self._sample_count += 1
            self._last_sample_ts = now
            self._latest_telemetry = {
                "Level": round(row[0], 3),
                "Flow": round(row[1], 3),
                "Fill_Valve": round(row[2], 3),
                "Discharge_Valve": round(row[3], 3),
                "Setpoint": round(row[4], 3),
                "System_Running": bool(system_running),
                "Override_Setpoint": bool(override_sp),
                "Override_Valves": bool(override_valves),
            }
            twin = self._twin
            seq_copy = np.asarray(self._seq_buf, dtype=np.float64) if (twin is not None and len(self._seq_buf) >= 4) else None

        res, conf = 0.0, 0.0
        if twin is not None and seq_copy is not None:
            r_seq, c_seq = twin.score_sequence(seq_copy)
            res = float(r_seq[-1])
            conf = float(c_seq[-1])

        with self._lock:
            self._latest_residual = res
            self._latest_conflict = conf
            self._score_hist.append((now, res, conf))
            cutoff = now - self.score_window_sec
            recent = [(r, c) for ts, r, c in self._score_hist if ts >= cutoff]
            if recent:
                r_arr = np.asarray([x[0] for x in recent], dtype=np.float64)
                c_arr = np.asarray([x[1] for x in recent], dtype=np.float64)
                self._window_res_p90 = float(np.percentile(r_arr, 90.0))
                self._window_conf_p90 = float(np.percentile(c_arr, 90.0))
            else:
                self._window_res_p90 = res
                self._window_conf_p90 = conf
            return self._window_res_p90, self._window_conf_p90

    def get_scores(self, now: float | None = None) -> tuple[float, float]:
        """Return recent 90th-percentile (physical_residual_score, actuation_safety_conflict)."""
        cur = float(now if now is not None else time.time())
        with self._lock:
            if self._twin is None or self._last_sample_ts <= 0.0:
                return 0.0, 0.0
            if (cur - self._last_sample_ts) > self.staleness_sec:
                return 0.0, 0.0
            return self._window_res_p90, self._window_conf_p90

    def start(self, bundle_dir_getter: Callable[[], Path] | None = None) -> bool:
        """Start non-blocking background PLC telemetry polling if physical_twin.pkl is present."""
        if os.getenv("CG_PLC_TWIN_ENABLED", "true").lower() in ("false", "0", "no"):
            return False

        if bundle_dir_getter is not None:
            try:
                self.load_twin_from_bundle(bundle_dir_getter())
            except Exception as exc:
                logger.debug("Skipping physical twin load during startup: %s", exc)

        with self._lock:
            if self._twin is None:
                return False
            if self._running:
                return True
            self.plc_host = os.getenv("CG_PLC_HOST", self.plc_host)
            self._reader = S7DB1Reader(host=self.plc_host)
            self._running = True
            self._thread = threading.Thread(
                target=self._poll_loop,
                daemon=True,
                name="CyberGuard-LivePLCTwin",
            )
            self._thread.start()
        return True

    def _poll_loop(self) -> None:
        while self._running:
            try:
                snap = self._reader.read_db1()
                with self._lock:
                    self._connected = True
                    self._last_error = ""
                    if not snap["System_Running"]:
                        self._seq_buf.clear()
                        self._score_hist.clear()
                        self._latest_residual = 0.0
                        self._latest_conflict = 0.0
                        self._window_res_p90 = 0.0
                        self._window_conf_p90 = 0.0
                        self._latest_telemetry = {
                            "Level": round(float(snap["Level"]), 3),
                            "Flow": round(float(snap["Flow"]), 3),
                            "Fill_Valve": round(float(snap["Fill_Valve"]), 3),
                            "Discharge_Valve": round(float(snap["Discharge_Valve"]), 3),
                            "Setpoint": round(float(snap["Setpoint"]), 3),
                            "System_Running": False,
                            "Override_Setpoint": bool(snap["Override_Setpoint"]),
                            "Override_Valves": bool(snap["Override_Valves"]),
                        }
                if snap["System_Running"]:
                    self.feed_telemetry_row(
                        snap["Level"],
                        snap["Flow"],
                        snap["Fill_Valve"],
                        snap["Discharge_Valve"],
                        snap["Setpoint"],
                        system_running=True,
                        override_sp=snap["Override_Setpoint"],
                        override_valves=snap["Override_Valves"],
                    )
                time.sleep(self.poll_interval_sec)
            except Exception as exc:
                self._reader.close()
                with self._lock:
                    self._connected = False
                    self._last_error = str(exc)
                time.sleep(1.0)

    def stop(self) -> None:
        with self._lock:
            self._running = False
            thread = self._thread
            self._thread = None
        self._reader.close()
        if thread and thread.is_alive():
            thread.join(timeout=1.5)
        with self._lock:
            self._connected = False

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": os.getenv("CG_PLC_TWIN_ENABLED", "true").lower() not in ("false", "0", "no"),
                "running": self._running,
                "connected": self._connected,
                "plc_host": self.plc_host,
                "twin_loaded": self._twin is not None,
                "twin_path": self._twin_path,
                "sample_count": self._sample_count,
                "latest_residual": round(self._latest_residual, 4),
                "latest_conflict": round(self._latest_conflict, 4),
                "window_residual_p90": round(self._window_res_p90, 4),
                "window_conflict_p90": round(self._window_conf_p90, 4),
                "latest_telemetry": dict(self._latest_telemetry),
                "last_error": self._last_error,
            }


default_live_plc_bridge = LivePhysicalTwinBridge()
