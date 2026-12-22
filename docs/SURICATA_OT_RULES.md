# CyberGuard Suricata OT/ICS Rules & Deterministic Allowlist (Zero Training Data)

This layer complements ML Pipeline v2 (`candidate-universal-ics-v9`) and `PhysicalTwinMonitor` with **zero-training-data** protection for industrial PLC/SCADA networks and their HMI web tier.

## Components

1. **Suricata 7.x+ Rule Pack — [`data/rules/cyberguard_ot_ics.rules`](../data/rules/cyberguard_ot_ics.rules)**
   - **Siemens S7comm / S7comm-Plus (TCP/102):** CPU Stop (`0x29`), PI-Service (`0x28`), Block Download (`0x1A`–`0x1C`), Program Upload (`0x1D`), Write Var (`0x05`), S7comm-Plus writes/mutations (`0x0542`, `0x04CA/0x04D4`).
   - **Modbus/TCP (TCP/502):** Single/Multiple Coil & Register Writes, Mask Write, Diagnostics/Listen-Only (`0x08`), Broadcast Writes (`UnitID 0x00`), Device ID Recon (`0x2B`).
   - **DNP3 (TCP/20000):** Cold/Warm Restart, Stop Application, Disable Unsolicited, Direct/Select Operate.
   - **EtherNet/IP & CIP (TCP/44818):** `ListIdentity`, CIP Write Tag (`0x4D/0x4E/0x53`), Reset/Start/Stop/Delete (`0x05`–`0x07`, `0x09`).
   - **IEC 60870-5-104 (TCP/2404):** Control/Setpoint Commands (`45–50`), Reset Process (`105`), Clock Sync/Parameter Modification (`103`, `110–113`).
   - **BACnet/IP (UDP/47808) & Omron FINS/TCP (TCP/9600):** WriteProperty/Reinitialize/CommControl, Memory Write, PLC Stop, Force Set/Reset.
   - **HMI Web Tier & OT Recon:** SQL Injection, XSS, Path Traversal, and Multi-Port OT SYN sweep.
   - All rules emit validated `mitre_technique_id` / `mitre_tactic_id` metadata compatible with CyberGuard's Suricata EVE Bridge (`POST /api/events/suricata/upload`).

2. **Offline / Windows Built-in Engine — [`backend/safety/ot_policy.py`](../backend/safety/ot_policy.py)**
   - **`OTSignatureMatcher`**: runs the rule pack directly on `.pcap`/`.pcapng` files or live payloads without requiring Suricata installed on Windows.
   - **`OTAllowlistPolicy`**: deterministic baseline enforcing `UNAUTHORIZED_CLIENT`, `UNAUTHORIZED_PROTOCOL_PORT`, `UNAUTHORIZED_WRITE`, `UNAUTHORIZED_CONTROL_CMD`, and `NOVEL_FUNCTION_CODE`. Includes `learn_from_pcap()` to generate a policy from **benign-only** traffic.
   - Example policy template: [`data/rules/ot_allowlist.example.json`](../data/rules/ot_allowlist.example.json).

3. **REST API — `/api/ot-policy/*` ([`backend/api/ot_policy.py`](../backend/api/ot_policy.py))**
   - `GET /api/ot-policy/rules`
   - `GET /api/ot-policy/allowlist` · `PUT /api/ot-policy/allowlist` (Admin)
   - `POST /api/ot-policy/check-flow`
   - `POST /api/ot-policy/scan-pcap`

## Deploying with Suricata on Linux

Copy `data/rules/cyberguard_ot_ics.rules` to `/etc/suricata/rules/`, enable it under `rule-files:` in `suricata.yaml`, and stream or upload `eve.json` to `POST /api/events/suricata/upload`.

> **Honest Scope:** Suricata signatures and allowlists catch known exploits, IT/HMI web attacks (SQLi/XSS), unauthorized clients, and dangerous control commands with zero training data. They **cannot** detect syntactically valid writes from an authorized HMI that violate plant physics (e.g., setting a boiler temperature dangerously high) — keep `PhysicalTwinMonitor` enabled for semantic/physical anomaly detection.
