"""Tests for CyberGuard Suricata OT/ICS Rule Pack, OTSignatureMatcher, and OTAllowlistPolicy."""
from __future__ import annotations

import io
import json
import re
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import app
from backend.safety.ot_policy import (
    DEFAULT_RULES_PATH,
    OTAllowlistPolicy,
    OTAssetPolicy,
    OTSignatureMatcher,
    load_suricata_ot_rules,
)
from backend.suricata.parser import iter_eve_stream


def test_suricata_ot_rules_pack_metadata_and_uniqueness():
    rules = load_suricata_ot_rules(DEFAULT_RULES_PATH)
    assert len(rules) == 37
    tech_re = re.compile(r"^T\d{4}(?:\.\d{3})?$")
    tact_re = re.compile(r"^TA\d{4}$")
    for sid, r in rules.items():
        assert 9800001 <= sid <= 9800099
        assert r.msg
        assert tech_re.match(r.mitre_technique_id), f"bad technique on SID {sid}: {r.mitre_technique_id}"
        assert tact_re.match(r.mitre_tactic_id), f"bad tactic on SID {sid}: {r.mitre_tactic_id}"


def test_signature_matcher_multi_protocol_and_hmi_web():
    m = OTSignatureMatcher(DEFAULT_RULES_PATH)

    # S7comm Stop (0x29), Download (0x1A), Write (0x05), S7+ SetMultiVariables (0x0542)
    s7_stop = bytes([0x03, 0x00, 0x00, 0x16, 0x02, 0xF0, 0x80, 0x32, 0x01] + [0] * 8 + [0x29, 0, 0, 0, 0])
    hits = m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.20", src_port=50000, dst_port=102, proto="TCP", payload=s7_stop)
    assert [h["alert"]["signature_id"] for h in hits] == [9800001]

    # S7 alert must pass CyberGuard's own strict Suricata EVE parser!
    raw_eve = (json.dumps(hits[0]) + "\n").encode("utf-8")
    parsed = list(
        iter_eve_stream(
            io.BytesIO(raw_eve),
            filename="test_ot.json",
            sensor_id="test-ot",
            max_bytes=4096,
            max_lines=100,
        )
    )
    assert len(parsed) == 1
    assert parsed[0].event is not None
    assert parsed[0].event.alert_signature_id == 9800001

    s7_read = bytes([0x03, 0x00, 0x00, 0x16, 0x02, 0xF0, 0x80, 0x32, 0x01] + [0] * 8 + [0x04, 0, 0, 0, 0])
    assert m.match_packet(src_ip="10.0.0.10", dst_ip="192.168.10.20", src_port=50000, dst_port=102, proto="TCP", payload=s7_read) == []

    # Modbus FC03 Read -> clean; FC06 Write & Broadcast FC05 -> alerts
    mb_read = bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x02])
    assert m.match_packet(src_ip="10.0.0.10", dst_ip="192.168.10.30", src_port=50001, dst_port=502, proto="TCP", payload=mb_read) == []

    mb_bcast = bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x00])
    sids = [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.30", src_port=50001, dst_port=502, proto="TCP", payload=mb_bcast)]
    assert 9800010 in sids and 9800016 in sids

    # DNP3 Cold Restart (0x0D)
    dnp_cold = bytes([0x05, 0x64, 0x08, 0xC4, 0, 0, 0, 0, 0, 0, 0, 0, 0x0D])
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.40", src_port=50002, dst_port=20000, proto="TCP", payload=dnp_cold)] == [9800018]

    # EtherNet/IP CIP Write Tag (0x4D)
    cpf_w = struct.pack("<IHH", 0, 0, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0x00B2, 2) + bytes([0x4D, 0x02])
    enip_w = struct.pack("<HHII8sI", 0x006F, len(cpf_w), 1, 0, b"\x00" * 8, 0) + cpf_w
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.50", src_port=50003, dst_port=44818, proto="TCP", payload=enip_w)] == [9800024]

    # IEC-104 General Interrogation (100) -> clean; Reset Process (105) -> 9800028
    iec_gi = bytes([0x68, 0x0E, 0, 0, 0, 0, 100, 1, 6, 0, 1, 0, 0, 0, 0, 0x14])
    assert m.match_packet(src_ip="10.0.0.10", dst_ip="192.168.10.60", src_port=50004, dst_port=2404, proto="TCP", payload=iec_gi) == []
    iec_rst = bytes([0x68, 0x0E, 0, 0, 0, 0, 105, 1, 6, 0, 1, 0, 0, 0, 0, 1])
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.60", src_port=50004, dst_port=2404, proto="TCP", payload=iec_rst)] == [9800028]

    # BACnet ReinitializeDevice (0x14) & Omron FINS CPU Stop (0x0402)
    bac_reinit = bytes([0x81, 0x0A, 0x00, 0x0C, 0x01, 0x04, 0x00, 0x05, 0x01, 0x14, 0x0C, 0x00])
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.70", src_port=47808, dst_port=47808, proto="UDP", payload=bac_reinit)] == [9800031]
    fins_stop = b"FINS" + struct.pack(">III", 26, 2, 0) + bytes([0x80, 0, 2, 0, 1, 0, 0, 2, 0, 1]) + struct.pack(">H", 0x0402)
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.80", src_port=50005, dst_port=9600, proto="TCP", payload=fins_stop)] == [9800033]

    # HMI Web SQLi, XSS, Traversal -> caught; benign GET -> clean
    assert m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.5", src_port=51000, dst_port=80, proto="TCP", payload=b"GET /api/status HTTP/1.1\r\nHost: hmi\r\n\r\n") == []
    sqli = b"GET /login?user=admin' UNION SELECT password FROM users-- HTTP/1.1\r\nHost: hmi\r\n\r\n"
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.5", src_port=51000, dst_port=80, proto="TCP", payload=sqli)] == [9800034]
    xss = b"GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: hmi\r\n\r\n"
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.5", src_port=51000, dst_port=80, proto="TCP", payload=xss)] == [9800035]
    trav = b"GET /static/../../etc/passwd HTTP/1.1\r\nHost: hmi\r\n\r\n"
    assert [h["alert"]["signature_id"] for h in m.match_packet(src_ip="10.0.0.99", dst_ip="192.168.10.5", src_port=51000, dst_port=80, proto="TCP", payload=trav)] == [9800036]


def test_allowlist_policy_enforces_client_write_control_and_roundtrip(tmp_path: Path):
    asset = OTAssetPolicy(
        ip="192.168.10.20",
        name="Boiler-PLC",
        role="plc",
        allowed_ports={102},
        allowed_clients={"192.168.10.50", "192.168.10.100"},
        allowed_write_clients={"192.168.10.100"},
        allowed_control_clients={"192.168.10.100"},
        allowed_fcs_by_client={"192.168.10.50": {0x04}},
    )
    pol = OTAllowlistPolicy(enabled=True, assets=[asset])
    p = tmp_path / "allowlist.json"
    pol.save(p)
    pol2 = OTAllowlistPolicy.load(p)

    s7_read = bytes([0x03, 0x00, 0x00, 0x16, 0x02, 0xF0, 0x80, 0x32, 0x01] + [0] * 8 + [0x04, 0, 0, 0, 0])
    s7_write = bytes([0x03, 0x00, 0x00, 0x16, 0x02, 0xF0, 0x80, 0x32, 0x01] + [0] * 8 + [0x05, 0, 0, 0, 0])
    s7_stop = bytes([0x03, 0x00, 0x00, 0x16, 0x02, 0xF0, 0x80, 0x32, 0x01] + [0] * 8 + [0x29, 0, 0, 0, 0])

    # Read-only HMI reading DB1 -> 0 violations
    assert pol2.evaluate_packet(src_ip="192.168.10.50", dst_ip="192.168.10.20", src_port=40000, dst_port=102, payload=s7_read) == []
    # Read-only HMI trying to write -> UNAUTHORIZED_WRITE + NOVEL_FUNCTION_CODE
    viols_w = [v["cyberguard_ot"]["violation"] for v in pol2.evaluate_packet(src_ip="192.168.10.50", dst_ip="192.168.10.20", src_port=40000, dst_port=102, payload=s7_write)]
    assert "UNAUTHORIZED_WRITE" in viols_w and "NOVEL_FUNCTION_CODE" in viols_w
    # Unknown attacker stopping PLC -> UNAUTHORIZED_CLIENT + UNAUTHORIZED_CONTROL_CMD
    viols_s = [v["cyberguard_ot"]["violation"] for v in pol2.evaluate_packet(src_ip="192.168.10.250", dst_ip="192.168.10.20", src_port=40000, dst_port=102, payload=s7_stop)]
    assert "UNAUTHORIZED_CLIENT" in viols_s and "UNAUTHORIZED_CONTROL_CMD" in viols_s
    # Authorized Engineering Station stopping PLC -> allowed
    assert pol2.evaluate_packet(src_ip="192.168.10.100", dst_ip="192.168.10.20", src_port=40000, dst_port=102, payload=s7_stop) == []
    # Flow check: unauthorized port
    assert pol2.evaluate_flow({"src_ip": "192.168.10.100", "dst_ip": "192.168.10.20", "dst_port": 502})[0]["cyberguard_ot"]["violation"] == "UNAUTHORIZED_PROTOCOL_PORT"


def test_ot_policy_api_endpoints():
    client = TestClient(app)
    r = client.get("/api/ot-policy/rules")
    assert r.status_code == 200
    assert r.json()["count"] == 37

    r2 = client.get("/api/ot-policy/allowlist")
    assert r2.status_code == 200
    assert "assets" in r2.json()

    r3 = client.post("/api/ot-policy/check-flow", json={"src_ip": "10.0.0.9", "dst_ip": "192.168.10.20", "dst_port": 102})
    assert r3.status_code == 200
    assert "violations" in r3.json()
