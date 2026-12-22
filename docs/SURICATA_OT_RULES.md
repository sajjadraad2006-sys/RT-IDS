# CyberGuard Suricata OT/ICS Rules & Deterministic Allowlist (Zero Training Data)

This layer complements ML Pipeline v2 (`candidate-universal-ics-v9`) and `PhysicalTwinMonitor` with **zero-training-data** protection for industrial PLC/SCADA networks and their HMI web tier.

## Components

1. **Suricata 7.x+ Rule Pack (v2, 40 rules) — [`data/rules/cyberguard_ot_ics.rules`](../data/rules/cyberguard_ot_ics.rules)**
   - **Siemens S7comm / S7comm-Plus (TCP/102):** CPU Stop (`0x29`), PI-Service (`0x28`), Block Download (`0x1A`–`0x1C`), Program Upload (`0x1D`), **Password Auth Attempt** (`Userdata 0x07`, Security `0x45/0x01`, `SID 9800038`), S7comm-Plus object mutations (`0x04CA/0x04D4/0x04F2`), plus Write Variable (`0x05`) & `0x0542` tuned to **`severity info` / `audit_only true`**.
   - **Modbus/TCP (TCP/502):** Diagnostics/Listen-Only (`0x08`), Broadcast Writes (`UnitID 0x00`), Device ID Recon (`0x2B`), plus routine FC `0x05/0x06/0x0F/0x10/0x16` writes tuned to **`severity info` / `audit_only true`**.
   - **DNP3 (TCP/20000):** Cold/Warm Restart, Stop Application, Disable Unsolicited, Direct/Select Operate.
   - **EtherNet/IP & CIP (TCP/44818):** `ListIdentity`, Reset/Start/Stop/Delete (`0x05`–`0x07`, `0x09`), plus CIP Write Tag (`0x4D/0x4E/0x53`) tuned to **`severity info` / `audit_only true`**.
   - **IEC 60870-5-104 (TCP/2404):** Control/Setpoint Commands (`45–50`), Reset Process (`105`), Clock Sync/Parameter Modification (`103`, `110–113`).
   - **BACnet/IP (UDP/47808) & Omron FINS/TCP (TCP/9600):** Reinitialize/CommControl, PLC Stop, Force Set/Reset, plus routine writes tuned to **`severity info` / `audit_only true`**.
   - **HMI / SCADA Web Tier:** SQL Injection (`9800034`), XSS (`9800035`), Path Traversal (`9800036`), and **Command Injection / Webshell** (`9800040`).
   - **Stateful OT Recon & Flood:** Multi-Port OT SYN Sweep (`9800037`: `>=8` unique destination ports touching `>=1` OT port in `10s`) and High-Rate OT Request Flood (`9800039`: `>=320` req pkts/s, configurable via `flood_pps_threshold`).
   - All rules emit validated `mitre_technique_id` / `mitre_tactic_id` metadata compatible with CyberGuard's Suricata EVE Bridge (`POST /api/events/suricata/upload`).

2. **Offline / Windows Built-in Engine — [`backend/safety/ot_policy.py`](../backend/safety/ot_policy.py)**
   - **`OTSignatureMatcher`**: runs the 40-rule pack + bounded stateful SYN-sweep & flood tracking directly on `.pcap`/`.pcapng` files or live payloads without requiring Suricata installed on Windows.
   - **`OTAllowlistPolicy`**: deterministic baseline enforcing `UNAUTHORIZED_CLIENT`, `UNAUTHORIZED_PROTOCOL_PORT`, `UNAUTHORIZED_WRITE`, `UNAUTHORIZED_CONTROL_CMD` (including S7 password auth `0x45/0x01`), and `NOVEL_FUNCTION_CODE`. Includes `learn_from_pcap()` to generate a policy from **benign-only** traffic.
   - Reports separate **`actionable_signature_matches`** vs **`audit_write_events`** so legitimate HMI writes never inflate high/critical alert counts.
   - Example policy template: [`data/rules/ot_allowlist.example.json`](../data/rules/ot_allowlist.example.json).

3. **REST API — `/api/ot-policy/*` ([`backend/api/ot_policy.py`](../backend/api/ot_policy.py))**
   - `GET /api/ot-policy/rules`
   - `GET /api/ot-policy/allowlist` · `POST /api/ot-policy/allowlist` (Admin)
   - `POST /api/ot-policy/check-flow`
   - `POST /api/ot-policy/scan-pcap`

4. **CLI Evaluation Scripts**
   - Single capture: `python scripts/scan_pcap_ot.py attack.pcap --learn-from benign.pcap`
   - Multi-capture benchmark: `python scripts/eval_ot_layers.py`

## Deploying with Suricata on Linux

Copy `data/rules/cyberguard_ot_ics.rules` to `/etc/suricata/rules/`, enable it under `rule-files:` in `suricata.yaml`, and stream or upload `eve.json` to `POST /api/events/suricata/upload`.

> **Honest Scope:**
> - **Rules + Allowlist** catch known exploits, S7 auth attempts, HMI web attacks (`SQLi`/`XSS`/`Traversal`/`CmdI`), port sweeps, high-rate floods (`>=320 req/s`), unauthorized clients, and privileged control commands with zero training data.
> - **Routine writes (`info`/`audit_only`)** are separated from actionable alerts so normal HMI/SCADA operation yields zero high/critical false positives; pair them with `OTAllowlistPolicy` to block rogue writers.
> - **Low-rate / stealth floods** below `320 req/s` and flow-level anomalies are handled by ML Pipeline v2 (`candidate-universal-ics-v9`).
> - **Syntactically valid writes from an authorized HMI** that violate plant physics (e.g., overheating a boiler) require `PhysicalTwinMonitor` (data-driven LOO Ridge + EWMA cross-sensor monitor).
