"""Tests for Live PLC Lab API and XSS-safe frontend DOM rendering."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
from starlette.testclient import TestClient

import struct

import backend.api.plc_lab as plc_lab_mod
from backend.config import BASE_DIR
from backend.detection.features import FEATURE_NAMES_V4
from backend.main import app
from scripts.collect_plant_c_sorting import DB1_SORTING_BYTES, unpack_sorting_db1

client = TestClient(app)


def test_plc_lab_js_uses_safe_dom_without_innerhtml():
    """Verify frontend/js/plc-lab.js avoids unsafe innerHTML/eval sinks."""
    js_path = BASE_DIR / "frontend" / "js" / "plc-lab.js"
    code = js_path.read_text(encoding="utf-8")
    assert ".innerHTML" not in code
    assert ".outerHTML" not in code
    assert "insertAdjacentHTML" not in code
    assert "eval(" not in code
    assert "window.CG.dom.el" in code


def test_plc_lab_status_handles_offline_plc(monkeypatch):
    """Status endpoint returns structured offline payload instead of crashing."""
    failing_client = MagicMock()
    failing_client.connect.side_effect = OSError("PLC unreachable")
    monkeypatch.setattr(plc_lab_mod, "S7Client", lambda **_: failing_client)

    resp = client.get("/api/plc-lab/status?plc_ip=192.168.10.20&plant=pickplace")
    assert resp.status_code == 200
    data = resp.json()
    assert data["online"] is False
    assert data["plc_ip"] == "192.168.10.20"
    assert data["plant"] == "pickplace"
    assert data["state"] is None
    assert "PLC unreachable" in data["error"]


def test_plc_lab_run_scenario_defense_off_offline_replay(monkeypatch):
    """With defense OFF and PLC offline, scenario returns unprotected replay response."""
    failing_client = MagicMock()
    failing_client.connect.side_effect = OSError("timed out")
    monkeypatch.setattr(plc_lab_mod, "S7Client", lambda **_: failing_client)

    resp = client.post(
        "/api/plc-lab/run-scenario",
        json={
            "scenario": "setpoint_manipulation",
            "defense_enabled": False,
            "plc_ip": "192.168.10.20",
            "plant": "pickplace",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["defense_enabled"] is False
    assert data["detected"] is False
    assert data["route"] == "unprotected_passthrough"
    assert data["z3_gate"] == "DISABLED"
    assert "Replay mode" in data["plc_effect"]["plc_note"]


def test_plc_lab_run_scenario_defense_on_detects_and_blocks_inline(monkeypatch):
    """With defense ON, malicious flow is classified, verified by Z3, and blocked inline."""
    norm = MagicMock()
    norm.transform.side_effect = lambda X: X

    clf = MagicMock()
    clf.confidence_threshold = 0.58
    clf.predict_batch.return_value = (np.array(["Setpoint_Manipulation"]), np.array([0.97]))

    stat = MagicMock()
    stat.filter_batch.return_value = np.array([False])
    stat.max_z_scores.return_value = np.array([1.2])

    ae = MagicMock()
    ae.threshold = 2.0
    ae.score_batch.return_value = np.array([4.5])

    monkeypatch.setattr(plc_lab_mod, "_get_models", lambda: (norm, clf, stat, ae))
    monkeypatch.setattr(
        plc_lab_mod,
        "_get_sample_flow",
        lambda sc, plant="pickplace": np.zeros((1, len(FEATURE_NAMES_V4)), dtype=np.float32),
    )

    resp = client.post(
        "/api/plc-lab/run-scenario",
        json={
            "scenario": "setpoint_manipulation",
            "defense_enabled": True,
            "plc_ip": "192.168.10.20",
            "plant": "pickplace",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["defense_enabled"] is True
    assert data["detected"] is True
    assert data["predicted_class"] == "Setpoint_Manipulation"
    assert data["confidence"] == 0.97
    assert data["plc_effect"]["blocked_inline"] is True
    assert data["mitre"].startswith("T0836")


def test_plc_lab_missing_model_bundle_returns_503(monkeypatch, tmp_path: Path):
    """Missing model bundle raises clean 503 instead of unhandled FileNotFoundError."""
    monkeypatch.setattr(plc_lab_mod, "MODEL_DIR", tmp_path / "missing_bundle")
    monkeypatch.setattr(plc_lab_mod, "_MODEL_CACHE", {})

    resp = client.post(
        "/api/plc-lab/run-scenario",
        json={
            "scenario": "setpoint_manipulation",
            "defense_enabled": True,
            "plc_ip": "192.168.10.20",
            "plant": "pickplace",
        },
    )
    assert resp.status_code == 503
    assert "not found" in resp.json()["detail"].lower()


def test_sorting_db1_unpack_roundtrip():
    """Verify 44-byte DB_SortingCtrl layout matches CyberGuard_SortingStation.scl."""
    raw = struct.pack(
        ">BBBBhhhhhhiiiiiii",
        0x61, 0x20, 0x51, 0x0A,
        2, 1, 350, 1, 4, 0,
        1, 4, 0, 0, 12, 9, 1,
    )
    assert len(raw) == DB1_SORTING_BYTES
    snap = unpack_sorting_db1(raw, ts=100.0)
    assert snap.system_running is True
    assert snap.override_actuators is False
    assert snap.lane1_state == 2
    assert snap.lane2_state == 1
    assert snap.push_dwell_ms == 350
    assert snap.target_vision_1 == 1
    assert snap.target_vision_2 == 4
    assert snap.vision_1 == 1
    assert snap.vision_2 == 4
    assert snap.counter_1 == 12
    assert snap.counter_2 == 9
    assert snap.safety_conflict == 1


def test_plc_lab_sorting_status_and_defense_on_off(monkeypatch):
    """Plant C (sorting) status and Defense OFF/ON scenario endpoints work cleanly."""
    failing_client = MagicMock()
    failing_client.connect.side_effect = OSError("PLC offline")
    monkeypatch.setattr(plc_lab_mod, "S7Client", lambda **_: failing_client)

    st = client.get("/api/plc-lab/status?plc_ip=192.168.10.20&plant=sorting")
    assert st.status_code == 200
    assert st.json()["plant"] == "sorting"
    assert st.json()["online"] is False

    off_res = client.post(
        "/api/plc-lab/run-scenario",
        json={
            "scenario": "actuator_tampering",
            "defense_enabled": False,
            "plc_ip": "192.168.10.20",
            "plant": "sorting",
        },
    )
    assert off_res.status_code == 200
    assert off_res.json()["defense_enabled"] is False
    assert off_res.json()["detected"] is False

    norm = MagicMock()
    norm.transform.side_effect = lambda X: X
    clf = MagicMock()
    clf.confidence_threshold = 0.58
    clf.predict_batch.return_value = (np.array(["Actuator_Tampering"]), np.array([0.94]))
    stat = MagicMock()
    stat.filter_batch.return_value = np.array([True])
    stat.max_z_scores.return_value = np.array([12.0])
    ae = MagicMock()
    ae.threshold = 2.0
    ae.score_batch.return_value = np.array([9.5])

    monkeypatch.setattr(plc_lab_mod, "_get_models", lambda: (norm, clf, stat, ae))
    sample = np.zeros((1, len(FEATURE_NAMES_V4)), dtype=np.float32)
    sample[0, 44] = 8.5
    sample[0, 45] = 1.0
    monkeypatch.setattr(plc_lab_mod, "_get_sample_flow", lambda sc, plant="sorting": sample)

    on_res = client.post(
        "/api/plc-lab/run-scenario",
        json={
            "scenario": "actuator_tampering",
            "defense_enabled": True,
            "plc_ip": "192.168.10.20",
            "plant": "sorting",
        },
    )
    assert on_res.status_code == 200
    body = on_res.json()
    assert body["detected"] is True
    assert body["predicted_class"] == "Actuator_Tampering"
    assert body["z3_gate"] == "SAFE_ALLOWED"
    assert body["plc_effect"]["blocked_inline"] is True



def test_warehouse_db_unpack_roundtrip_and_auto_detect():
    import struct
    from scripts.collect_ics_dataset import S7Client as RealS7Client
    from scripts.collect_plant_d_warehouse import (
        _LocalWarehousePLCServer,
        read_warehouse_db,
        resolve_warehouse_db,
        restore_warehouse,
        unpack_warehouse_db,
        write_db_bytes,
    )

    # Check normal Lift Moving_Z noise suppression vs active sensor override preservation
    raw_lift_benign = struct.pack(
        ">BBBBhhhhhhiiiii",
        0x39, 0x00, 0x40, 0x10,  # System_Running=1, Spoof_*=1; b2=0x40 (Moving_Z=1, At_Middle=0); b3=0x10 (Cmd_Lift)
        3, 350, 1, 1, 1, 0, 1, 55, 0, 0, 1,  # fsm_state=3, raw_conflict=1
    )
    snap_lift = unpack_warehouse_db(raw_lift_benign, db_num=3)
    assert snap_lift.raw_safety_conflict == 1
    assert snap_lift.safety_conflict == 0

    raw_spoof_conflict = struct.pack(
        ">BBBBhhhhhhiiiii",
        0x05, 0x00, 0x40, 0x10,  # Override_Sensors=1 -> b0=0x05
        3, 350, 1, 1, 1, 0, 1, 55, 0, 0, 1,
    )
    snap_spoof = unpack_warehouse_db(raw_spoof_conflict, db_num=3)
    assert snap_spoof.safety_conflict == 1

    srv = _LocalWarehousePLCServer(db_num=3)
    port = srv.start()
    cli = RealS7Client(host="127.0.0.1", port=port, timeout=2.0)
    try:
        cli.connect()
        assert resolve_warehouse_db(cli) == 3
        s0 = read_warehouse_db(cli)
        assert s0.fsm_state == 2
        assert s0.lift_dwell_ms == 350
        assert s0.target_position == 55
        assert s0.safety_conflict == 0

        # Inject unsafe setpoint tamper
        write_db_bytes(cli, 3, 1, bytes([0x20]))
        write_db_bytes(cli, 3, 6, struct.pack(">h", 40))
        write_db_bytes(cli, 3, 20, struct.pack(">i", 99))
        s1 = read_warehouse_db(cli)
        assert s1.lift_dwell_ms == 40
        assert s1.forced_target_pos == 99
        assert s1.safety_conflict == 3

        assert restore_warehouse(cli) == 3
        s2 = read_warehouse_db(cli)
        assert s2.lift_dwell_ms == 350
        assert s2.forced_target_pos == 55
        assert s2.safety_conflict == 0
    finally:
        cli.close()
        srv.stop()


def test_plc_lab_warehouse_status_restore_and_defense_on_off(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from backend.api import plc_lab
    from scripts.collect_ics_dataset import S7Client as RealS7Client
    from scripts.collect_plant_d_warehouse import _LocalWarehousePLCServer

    srv = _LocalWarehousePLCServer(db_num=3)
    port = srv.start()

    def _local_s7_factory(host: str = "127.0.0.1", port_arg: int = 102, timeout: float = 3.0):
        return RealS7Client(host="127.0.0.1", port=port, timeout=timeout)

    monkeypatch.setattr(plc_lab, "S7Client", _local_s7_factory)
    app = FastAPI()
    app.include_router(plc_lab.router)
    client = TestClient(app)

    try:
        st = client.get("/api/plc-lab/status?plc_ip=192.168.10.20&plant=warehouse").json()
        assert st["online"] is True
        assert st["state"]["db_num"] == 3
        assert "DB3 FSM:" in st["state"]["step"]
        assert st["state"]["safety_conflict"] == 0

        # Defense OFF: real S7 writes hit DB3 and impact the PLC
        off_resp = client.post(
            "/api/plc-lab/run-scenario",
            json={"scenario": "setpoint_manipulation", "defense_enabled": False, "plc_ip": "192.168.10.20", "plant": "warehouse"},
        ).json()
        assert off_resp["defense_enabled"] is False
        assert off_resp["detected"] is False
        assert off_resp["plc_effect"]["executed_on_live_plc"] is True
        assert off_resp["plc_effect"]["db_num"] == 3
        assert off_resp["plc_effect"]["lift_dwell_ms"] == 40
        assert off_resp["plc_effect"]["target_position"] == 99
        assert off_resp["plc_effect"]["safety_conflict"] == 3

        # Restore back to safe defaults
        rst = client.post("/api/plc-lab/restore?plc_ip=192.168.10.20&plant=warehouse").json()
        assert rst["ok"] is True
        assert rst["db_num"] == 3
        assert rst["safety_conflict"] == 0
        assert rst["min_wait_ms"] == 350

        # Defense ON: Model + Z3 Gate blocks attack inline without touching DB3
        srv.unsafe_writes_executed = 0
        on_resp = client.post(
            "/api/plc-lab/run-scenario",
            json={"scenario": "actuator_tampering", "defense_enabled": True, "plc_ip": "192.168.10.20", "plant": "warehouse"},
        ).json()
        assert on_resp["defense_enabled"] is True
        assert on_resp["detected"] is True
        assert on_resp["z3_gate"] == "SAFE_ALLOWED"
        assert on_resp["plc_effect"]["blocked_inline"] is True
        assert srv.unsafe_writes_executed == 0

        # Defense ON: DDoS scenario also detected and blocked inline
        ddos_resp = client.post(
            "/api/plc-lab/run-scenario",
            json={"scenario": "ddos", "defense_enabled": True, "plc_ip": "192.168.10.20", "plant": "warehouse"},
        ).json()
        assert ddos_resp["detected"] is True
        assert ddos_resp["plc_effect"]["blocked_inline"] is True

        # Defense ON: Benign normal passes through
        ben_resp = client.post(
            "/api/plc-lab/run-scenario",
            json={"scenario": "benign_normal", "defense_enabled": True, "plc_ip": "192.168.10.20", "plant": "warehouse"},
        ).json()
        assert ben_resp["detected"] is False
        assert ben_resp["plc_effect"]["blocked_inline"] is False
    finally:
        srv.stop()


def test_plc_lab_pickplace_autodetects_db3_over_db1_levelctrl(monkeypatch):
    """When DB1 is 54-byte LevelCtrl and DB3 is 20-byte PickPlaceCtrl, pickplace targets DB3."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from backend.api import plc_lab
    from scripts.collect_plant_b_pickplace import resolve_pickplace_db

    db_mem = {
        1: bytearray(54),  # DB_LevelCtrl (54 bytes)
        3: bytearray(b"\x01\x00\x00\x00\x00\x02\x01\xc2" + b"\x00" * 12),  # DB_PickPlaceCtrl (20 bytes, Step=2, Min_Wait=450)
    }

    class FakeS7:
        def __init__(self, host="192.168.10.1", port=102, timeout=1.2):
            self.host = host
            self._sock = object()
            self._lock = __import__("threading").Lock()
            self._seq = 1

        def connect(self):
            return None

        def close(self):
            return None

        def _next_seq(self):
            self._seq += 1
            return self._seq

    def fake_read_db_bytes(cli, db_num, n_bytes, start_byte=0):
        buf = db_mem.get(int(db_num))
        if buf is None or start_byte + n_bytes > len(buf):
            return (0x0A if buf is None else 0x05), b""
        return 0xFF, bytes(buf[start_byte : start_byte + n_bytes])

    def fake_write_db_bytes(cli, db_num, start_byte, payload):
        buf = db_mem[int(db_num)]
        buf[start_byte : start_byte + len(payload)] = payload

    monkeypatch.setattr(plc_lab, "S7Client", FakeS7)
    monkeypatch.setattr("scripts.collect_plant_b_pickplace.read_db_bytes", fake_read_db_bytes)
    monkeypatch.setattr("scripts.collect_plant_b_pickplace.write_db_bytes", fake_write_db_bytes)
    monkeypatch.setattr(plc_lab, "write_db_bytes", fake_write_db_bytes)

    assert resolve_pickplace_db(FakeS7()) == 3

    app = FastAPI()
    app.include_router(plc_lab.router)
    c = TestClient(app)

    st = c.get("/api/plc-lab/status?plc_ip=192.168.10.1&plant=pickplace").json()
    assert st["online"] is True
    assert st["state"]["db_num"] == 3
    assert st["state"]["min_wait_ms"] == "450 ms"

    res = c.post(
        "/api/plc-lab/run-scenario",
        json={"scenario": "setpoint_manipulation", "defense_enabled": False, "plc_ip": "192.168.10.1", "plant": "pickplace"},
    ).json()
    assert res["plc_effect"]["db_num"] == 3
    assert res["plc_effect"]["min_wait_ms"] == 3500
    assert db_mem[1] == bytearray(54)  # DB1 untouched!
    assert struct.unpack(">h", db_mem[3][6:8])[0] == 3500

    rst = c.post("/api/plc-lab/restore?plc_ip=192.168.10.1&plant=pickplace").json()
    assert rst["ok"] is True
    assert rst["db_num"] == 3
    assert rst["min_wait_ms"] == 450
