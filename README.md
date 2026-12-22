# CyberGuard — Hybrid Real-Time Intrusion Detection & Guarded Containment (RT-IDS)

**University of Basrah — College of Engineering — Department of Mechatronics Engineering**

CyberGuard (RT-IDS) is an offline-first, hybrid intrusion detection and guarded security analysis platform. It combines a 4-stage network flow detection pipeline (schema/normalization, statistical Z-score evidence, GPU/CPU XGBoost multi-class classification, and a PyTorch autoencoder for unknown-anomaly detection), Suricata EVE ingestion, local MITRE ATT&CK / D3FEND / KEV / EPSS / OSV context, advisory LLM reasoning, and a formally checked `simulation`-by-default response gate.

---

## Architecture Overview

1. **Detection Pipeline v2 ([`backend/detection/`](backend/detection/))**
   - **Stage 1 — Schema & Normalization ([`features.py`](backend/detection/features.py), [`normalizer.py`](backend/detection/normalizer.py)):** Supports both the 32-feature legacy/multi-year schema (`FEATURE_NAMES`, `cyberguard-flow-features-v1`) and the Track 3 **46-feature PCAP-native CPS/OT schema** (`FEATURE_NAMES_V4`, `cyberguard-cps-features-v4`, adding 8 cross-flow/temporal/structural features + 6 L2/OT-ICS/physical-state features). `Normalizer` applies signed `log1p` compression (`log_transform_skewed=True`) on heavy-tailed volumetric & window-rate features, followed by `RobustScaler` standardization and `[-50, 50]` clipping.
   - **Stage 2 — Known-Attack Classifier ([`classifier.py`](backend/detection/classifier.py)):** Multi-class XGBoost (CUDA GPU when available) + optional **LightGBM ensemble** with disjoint validation **early stopping** and post-hoc **temperature scaling**, evaluated on **every** accepted flow row (Pipeline v2 classifier-first invariant).
   - **Stage 3 — Statistical Evidence ([`statistical.py`](backend/detection/statistical.py)):** Benign-fitted Z-score deviation evidence (`threshold` calibrated on held-out benign `p99`). Discrete protocol flags with zero training variance clamp safely to `<= 2.0` rather than poisoning scores; Z-score evidence never short-circuits known-attack classification.
   - **Stage 4 — Autoencoder Unknown-Anomaly Detector ([`autoencoder.py`](backend/detection/autoencoder.py)):** Supports legacy MLP (`64 -> 32 -> 16`) and **`HybridResAE v2`** (`N -> 128 -> 64 -> 12` denoising residual network with `LayerNorm` + `SiLU`, per-feature standardized reconstruction error, **Multi-Centroid Mahalanobis** via `MiniBatchKMeans` `k=24`, and zero-backprop **site-local recalibration** `recalibrate_site_local`), trained exclusively on normalized benign flows with empirical 99.0th percentile calibration.
   - **Deterministic Routing ([`router.py`](backend/detection/router.py)):** Routes each flow explicitly to `known_attack`, `unknown_anomaly_review`, `human_review`, or `benign` without silently dropping low-confidence rows.

2. **Ingestion & Evidence Sources**
   - **Flow Record Uploads (`POST /api/detect/upload`):** Supports `.csv`, `.tsv`, `.json`, `.ndjson`, and `.jsonl` (enforcing duplicate JSON key checks and row/byte bounds).
   - **Suricata EVE Bridge (`POST /api/events/suricata/*`):** Bounded EVE ingestion (`cyberguard-security-event-v1`) with strict ATT&CK rule metadata provenance (`docs/SURICATA_EVIDENCE_BRIDGE.md`).
   - **Live Sniffer Worker ([`live_sniffer.py`](backend/detection/live_sniffer.py), [`live_worker.py`](backend/detection/live_worker.py)):** Optional live capture worker under `/api/detect/live/*` supporting IPv4 (TCP/UDP/ICMP) flow aggregation; refuses autonomous containment unless the active bundle is `production_approved=true` and Dual/Two-Person approval holds.
   - **Independent PCAP Flow Extractor & Evaluator ([`pcap_extractor.py`](backend/detection/pcap_extractor.py), [`benchmark_labels.py`](backend/detection/benchmark_labels.py), [`eval_pcap.py`](scripts/eval_pcap.py)):** Streaming `.pcap` / `.pcapng` / `.pcap.gz` -> 32-feature (`v1`) or 46-feature (`v4`) canonical flow vectors with $O(1)$ `FlowContextTracker` parity with [`live_sniffer.py`](backend/detection/live_sniffer.py), ARP L2 MAC-IP tracking, Modbus/DNP3/S7comm/MQTT payload header parsing, and per-flow ground-truth label adapters (`ait_russellmitchell`, `ctu13_binetflow`) under [`docs/INDEPENDENT_EVALUATION.md`](docs/INDEPENDENT_EVALUATION.md).
   - **Future Adapter:** Zeek `conn.log` JSON schema specification ([`docs/LIVE_INGESTION_DESIGN.md`](docs/LIVE_INGESTION_DESIGN.md)) — design only, not yet implemented.

3. **Security Knowledge, Safety Gate & Advisory Response**
   - **Local Knowledge Graph ([`backend/mitre/`](backend/mitre/), [`backend/intelligence/`](backend/intelligence/)):** Synchronized Enterprise ATT&CK v19.1 (`enterprise-attack-v19.1.json`, 697 active techniques), D3FEND v1.5.0 (272 defensive techniques, 4,154 inferred relationships), plus CISA KEV, FIRST EPSS, and OSV caches.
   - **Advisory Reasoning ([`backend/decision/`](backend/decision/), [`backend/llm/`](backend/llm/)):** Constrained JSON schema over bounded Smart Logs (`Foundation-Sec-8B` / `RedSage-8B` via local `llama-server` or remote OpenAI-compatible API) with deterministic policy fallback.
   - **Formally Verified CPS Actuator Gate ([`backend/safety/formal_verifier.py`](backend/safety/formal_verifier.py), [`backend/safety/physical_twin.py`](backend/safety/physical_twin.py), [`backend/actuators/router.py`](backend/actuators/router.py)):** Verifies safety invariants ($I_1$ protected hosts/services, $I_2$ D3FEND action conformance, $I_3$ atomic HMAC-SHA256 rollback receipts, $I_4$ proportionality, and **$I_5$ Physical Safety Envelope & Interlock Preservation** preventing severing PLC/controller links during active physical transients or emergency interlocks without dual approval + verified safe fallback) via an embedded **Z3 SMT solver** (`z3-solver`, with SymPy fallback) + SMT-LIB2 certificates. Includes `PhysicalTwinMonitor` (dual-view cross-sensor LOO Ridge + temporal dynamics predictor, validated on `HAI-23.05`). Defaults to `simulation` mode and blocks live enforcement when `evaluation_only` or lacking a distinct Two-Person approver (`CG_LIVE_APPROVER_ID`).

---

## Model Bundles & Honest Verification State

CyberGuard separates committed fallback fixtures from full-dataset candidate bundles ([`backend/detection/bundles.py`](backend/detection/bundles.py), [`backend/detection/integrity.py`](backend/detection/integrity.py)):

| Bundle Path | Scope & Status | Notes |
|---|---|---|
| [`data/models/trained/`](data/models/trained/) | 4 classes (`Benign`, `Bot`, `DDoS`, `PortScan`), `production_approved: false` | Committed legacy synthetic-shape fallback bundle used when `data/models/active_bundle.json` is absent (default on fresh clones). |
| [`data/models/candidates/candidate-unified-cps-v4/`](data/models/candidates/candidate-unified-cps-v4/) | 6 PCAP-native classes (`Benign`, `Bot`, `DDoS`, `DoS`, `Infiltration`, `PortScan`) + 2 L2/DNS OOD labels, `production_approved: false` (`shadow_only_not_promoted`) | **Latest Track 3 CPS (`v4`, 46 features):** trained exclusively on raw PCAPs (`CICIoT2023`, `IoT-23`, `CTU-13` scenarios `1, 4`) with zero legacy-CSV zero-fill leakage; XGBoost CUDA + LightGBM ensemble + `HybridResAE v2` (`128->64->12`, `k=24`). |
| [`data/models/candidates/candidate-unified-2017-2024-v3/`](data/models/candidates/candidate-unified-2017-2024-v3/) | 8 classes (`Benign`, `Bot`, `BruteForce`, `DDoS`, `DoS`, `Infiltration`, `PortScan`, `WebAttack`) + 4 OOD-only labels, `production_approved: false` (`candidate_status: shadow_only_not_promoted`) | **Multi-year `v3` candidate (32 features):** trained jointly across 125 verified captures spanning **2017–2024** (`CICIDS2017`, `CSE-CIC-IDS2018`, `CICDDoS2019`, `IoT-23`, `HIKARI-2021/2022`, `CICIoT2023`, `CICIoMT2024`) with upgraded `HybridResAE v2`. |
| [`data/models/candidates/candidate-unified-2017-2022-v2/`](data/models/candidates/candidate-unified-2017-2022-v2/) | 8 classes, `production_approved: false` (`shadow_only_not_promoted`) | Prior 2017–2022 19-capture benchmark retained locally for comparison (`Macro F1 = 0.7819`, `PortScan F1 = 0.3778`). |
| [`data/models/candidate_cicids2017/`](data/models/candidate_cicids2017/) | 8 classes, `production_approved: false` (`evaluation_only: true`) | Legacy single-year CICIDS2017 baseline bundle retained for historical comparison (`Macro F1 = 0.6891`, `Bot = 0.0000`). |

Promotion to `production_approved: true` requires passing independent intake, untouched labeled PCAP evaluation, and `cyberguard-shadow-report-v3` validation under [`docs/INDEPENDENT_EVALUATION.md`](docs/INDEPENDENT_EVALUATION.md) plus explicit human approval via `backend/detection/promote.py`.

---

## Measured Track 3 CPS Benchmark (`candidate-unified-cps-v4`, 46 PCAP-Native Features)

Trained via `python scripts/prepare_v4_pcap_caches.py` + `python scripts/train_unified_v4.py` across **39 raw PCAP captures** (`CICIoT2023`, `IoT-23`, `CTU-13` scenarios `1, 4`) using **46 PCAP-native features** (`cyberguard-cps-features-v4`, zero legacy-CSV zero-fill mixing):

- **Deduplicated Held-Out Test (`N = 249,379` across 6 classes) & Unseen OOD (`N = 154,591`: `DNS_Spoofing`, `MITM-ArpSpoofing`):**
  - **XGBoost CUDA + LightGBM Ensemble (`lgb_weight=0.35`, `temp=1.212`):** Accuracy **`0.9491`**, Weighted F1 **`0.9487`**, **Macro F1 `0.9310`** (`Infiltration = 0.9972`, `PortScan = 0.9854`, `Benign = 0.9579`, `DoS = 0.8995`, `DDoS = 0.8951`, `Bot = 0.8505`).
  - **Full Pipeline v2 (Binary Attack vs Benign):** Precision **`0.9841`**, Recall **`0.9585`**, **F1 = `0.9711`** (up from `0.9423` in `v3`).
  - **Stage 4 `HybridResAE v2` (`46 -> 128 -> 64 -> 12`, `k=24` Multi-Centroid Mahalanobis):** Attack OOD detection rate = **`84.41%`** (`0.844071`), benign FPR = **`1.35%`** (`0.013486`), attack-to-benign ratio = **`80.2x`** (`34.9167` vs `0.4354`).
  - **Unseen L2/DNS Spoofing OOD (`154,591` flows):** `HybridResAE v2` flag rate = **`16.55%`** (6.4x higher than `v3`'s `2.58%`), Pipeline actionable rate = **`40.22%`** (nearly 2x `v3`'s `21.20%`).
- **Untouched Independent Labeled PCAP Benchmarks (`v4` vs `v3`):**
  - **`CTU-13` Scenario 12 (`9,196` flows, `.binetflow` ground truth):** `Bot` Precision **`0.9832`** (vs `0.5852`), `Bot` F1 **`0.3423`** (vs `0.0565`), Pipeline Binary F1 **`0.5791`** (vs `0.2700`), Benign FPR **`16.54%`** (vs `28.00%`).
  - **`AIT-LDSv2` (`686,813`–`690,150` flows across 4 `russellmitchell` PCAPs):** Pre-calibration `HybridResAE` Attack Detection **`92.78%`** (vs `60.56%` `v3`), Pipeline Binary F1 **`0.9042`** (vs `0.8950`). After zero-backprop site-local AE calibration on `7,739` pure benign flows (`ait_webserver_day2.pcap`), full 4-PCAP **AE Benign FPR drops from `23.16%` to `1.47%`** while **AE Attack Detection holds at `92.50%`**, raising **Pipeline Binary F1 to `0.9283`** (`Precision 0.9293`, `Recall 0.9273`, overall `Benign FPR` halved from `43.48%` to `24.45%`).
- **Physical Twin & Z3 $I_5$ (`HAI-23.05` ICS Plant Telemetry):** `PhysicalTwinMonitor` (`hai-train1.csv` -> `hai-test1.csv`, `54,000` steps) achieves **`ROC-AUC = 0.8202`** (`2.67x` mean residual separation) and gates link-severing actions via Z3 Invariant $I_5$.

---

## Universal PLC/ICS Extension (`feat/universal-plc-ics-v7` — Zero-Data OT Rules v2 + `candidate-universal-ics-v9`)

To reduce dependence on hard-to-collect PLC attack captures across arbitrary plants (boiler, conveyor, pick-and-place, warehouse), CyberGuard now combines three complementary layers:

1. **Zero-Training-Data Suricata OT/ICS Rule Pack v2 (`40` rules) + Deterministic Allowlist ([`docs/SURICATA_OT_RULES.md`](docs/SURICATA_OT_RULES.md)):**
   - [`data/rules/cyberguard_ot_ics.rules`](data/rules/cyberguard_ot_ics.rules) (`SID 9800001..9800040`) covers **S7comm / S7comm-Plus**, **Modbus/TCP**, **DNP3**, **EtherNet/IP CIP**, **IEC-60870-5-104**, **BACnet/IP**, **Omron FINS**, **S7 Password Auth (`0x45/0x01`, `SID 9800038`)**, **HMI Web (`SQLi`, `XSS`, `Path Traversal`, `CmdI/Webshell`)**, and **stateful OT SYN sweep (`SID 9800037`) & high-rate OT flood (`>=320 req/s`, `SID 9800039`)**.
   - Runs natively on **Linux Suricata 7.x+** AND offline on **Windows without Suricata installed** via [`backend/safety/ot_policy.py`](backend/safety/ot_policy.py) (`OTSignatureMatcher` + `OTAllowlistPolicy`), exposed at `/api/ot-policy/*`, `scripts/scan_pcap_ot.py`, and wired into `LiveFlowWorker`.
   - Routine PLC writes are tuned to `severity info` / `audit_only true` (paired with `OTAllowlistPolicy` `SID 9800090..9800094`).
   - **Verified on 19 real PCAPs (`python scripts/eval_ot_layers.py`, [`data/rules/ot_rules_v2_eval.json`](data/rules/ot_rules_v2_eval.json)):**
     - **8 Benign captures (`253,058` packets, incl. WinCC S400, ITI Plant1, Plants A/B/D, 4SICS Day 2, AIT HTTP):** **`0` actionable false positives** (routine writes logged cleanly as `audit_only`).
     - **11 Attack captures (S7 Stop, TIA OB1/HW Download, S7 AuthPassword, EIP Firmware/Control, Plant A/B Portscan, Plant A/B Flood):** **`11/11` caught** (`actionable > 0`).
2. **Class-Balanced Multi-Plant ML Bundle (`candidate-universal-ics-v9`, `production_approved: false`, `evaluation_only: true`):**
   - Active in [`backend/api/plc_lab.py`](backend/api/plc_lab.py); trained on `133,218` rows across 15 ICS/OT ports (`universal_v9_report.json`):
     - `Plant A LevelControl (n=932)`: `F1 = 0.9685` · `FPR = 5.77%` · `Macro F1 = 0.9279`
     - `Plant B PickPlace v8 (n=1,532)`: `F1 = 0.9712` · `FPR = 12.06%` · `Macro F1 = 0.7224`
     - `Plant D Warehouse (n=186)`: `F1 = 0.8400` · `FPR = 3.03%` · `Macro F1 = 0.8029`
     - `KIT S7-1512/1516 (n=3,189)`: `F1 = 0.9711` · `FPR = 0.13%` · `Macro F1 = 0.9851`
     - `QUT S7comm 2017 (n=721)`: `F1 = 0.8571` · `FPR = 12.27%` · `Macro F1 = 0.8523`
     - `Lemay Modbus 2016 (n=2,243)`: `F1 = 0.8000` · `FPR = 0.18%` · `Macro F1 = 0.7138`
     - `CIC Modbus 2023 (n=12,000)`: `F1 = 0.9923` · `FPR = 0.14%` · `Macro F1 = 0.9955`
     - `Edge-IIoTset (n=15,210)`: `F1 = 0.9974` · `FPR = 0.52%` · `Macro F1 = 0.9750`
     - `IT/IoT unified_v4 (n=29,167)`: `F1 = 0.9691` · `FPR = 9.83%` · `Macro F1 = 0.9476`
     - `4SICS Day 2 (Zero-Shot, n=5,000)`: `FPR = 1.68%` · `Macro F1 = 0.9994`
     - `ITI EtherNet/IP PLC Attacks (OOD, n=159)`: `F1 = 0.7909` · `FPR = 0.00%`
3. **`PhysicalTwinMonitor` (Data-Driven Cross-Sensor Residual Monitor):**
   - Catches syntactically valid writes from authorized HMIs/engineering stations (LOO Ridge + Lag-1 AR + dual-scale causal EWMA) that neither signatures nor allowlists can see.

> **Honest Scope:** Zero-data rules + allowlists eliminate routine HMI write noise and catch known control/auth/web/recon/flood attacks immediately; `v9` handles flow anomalies & low-rate floods (`<320 req/s`); `PhysicalTwinMonitor` covers semantic physics tampering from authorized IPs. All candidate ML bundles remain `production_approved: false`.

---

## Measured Multi-Year Benchmark (`candidate-unified-2017-2024-v3`, Pipeline v2)

Trained via `python scripts/prepare_external_caches.py` + `python scripts/train_unified_v3.py` across **125 verified captures** spanning **CICIDS2017** (8 CSVs), **CSE-CIC-IDS2018** (9 CSVs), **CICDDoS2019** (18 CSVs), **IoT-23** (14 PCAP scenarios + `conn.log.labeled`), **HIKARI-2021/2022** (2 encrypted flow CSVs), **CICIoT2023** (27 in-scope + 3 OOD-only raw PCAPs extracted via [`pcap_extractor.py`](backend/detection/pcap_extractor.py)), and **CICIoMT2024** (49 in-scope + 2 OOD-only CICFlowMeter CSVs) using **only the 32 canonical flow features** (microseconds):

- **Capture-Disjoint Forward-in-Time Split (60/20/20) & Global Deduplication (`split` in [`metrics.json`](data/models/candidates/candidate-unified-2017-2024-v3/metrics.json)):**
  - Raw records: **Train** `11,701,054` · **Calibration** `3,900,366` · **Final Held-Out Test** `3,900,416` · **Unseen OOD Test** `213,297`.
  - After global label-independent exact + near feature-only deduplication (`training -> calibration -> final_test -> ood_test`):
    - **Train:** `5,480,750` unique flows (`2,571,423` stratified balanced fit rows: `1,800,000` Benign + `771,423` Attacks)
    - **Calibration:** `1,596,432` unique flows (`1,195,292` Benign + `401,140` Attacks)
    - **Held-Out Test (`N`):** `1,511,678` unique flows (`1,143,155` Benign + `368,523` Attacks)
    - **Unseen OOD Test:** `122,770` unique flows (`DNS_Spoofing` `50,004`, `MITM-ArpSpoofing` `70,470`, `MQTT-Malformed_Data` `1,263`, `ARP_Spoofing` `1,033`)

### 1. Stage-Level ML Results (Held-Out Test Partition, `N = 1,511,678`)

| Detector / Component | Weighted F1 | Macro F1 | Precision | Recall | Batch Latency (ms/flow) | Notes |
|---|---:|---:|---:|---:|---:|---|
| **XGBoost Classifier** (`8 classes`) | **0.9665** | **0.8505** | **0.9666** | **0.9669** | `0.003035` | Accuracy `0.9669`, 10-bin ECE `0.006622`, calibrated `conf >= 0.58` |
| **Full Pipeline v2 (Binary Attack vs Benign)** | — | — | **0.9362** | **0.9485** | `0.004099` | Binary Attack **F1 = `0.9423`** (up from `0.8333` in `v2`), Benign FPR **`2.08%`** (`0.020834`) |
| **Statistical Z-Score** (calibrated `thr=7.7135`) | — | — | `0.8069` | `0.0915` | `0.000611` | Binary Attack F1 `0.1643`; independent anomaly evidence only |
| **Isolation Forest Baseline** (`n=50,000` sample) | — | — | `0.8180` | `0.0580` | `0.003401` | Binary Attack F1 `0.1083`; classical unsupervised baseline |
| **Deep Autoencoder (`HybridResAE`)** (`128 -> 64 -> 24`) | — | — | — | — | `0.000453` | Trained on `500,000` stratified Benign; Mean Benign score `0.4256` vs Attack score `5.3810` (**12.64x ratio**) |

- **Autoencoder OOD Calibration (`HybridResAE`):** Empirical `99.0`th validation percentile threshold = `2.3817`. On held-out test flows: benign false-positive rate = **`1.00%`** (`0.010036`, down from `1.50%` in `v2`), attack OOD detection rate = **`54.92%`** (`0.549187`, up from `28.63%` in `v2` and `38.45%` with plain MLP).
- **Combined Vectorized ML Inference:** `0.004099 ms/flow` (`243,961.9 flows/sec` batch computation in `metrics.json`; HTTP `/upload` latency includes CSV/JSON parsing and database persistence overhead).
- **Routing Breakdown (`N = 1,511,678`):** `benign`: `1,139,303` · `known_attack`: `340,810` · `unknown_anomaly_review`: `21,737` · `human_review`: `9,828`.

### 2. Per-Class Classifier Breakdown (`v4` vs `v3` vs `v2` vs Historical `candidate_cicids2017`)

| Class | `v4` Prec | `v4` Rec | `v4` F1 (`N=249K`) | `v4` PR-AUC | `v4` Support | `v3` F1 (`N=1.51M`) | `v2` F1 (`N=1.16M`) | `cicids2017` F1 (`N=406K`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `Benign` | `0.9251` | `0.9931` | `0.9579` | `0.9825` | `90,762` | **0.9863** | `0.9891` | `0.9931` |
| `Bot` | `0.8629` | `0.8385` | `0.8505` | `0.9217` | `7,406` | **0.9731** | `0.9927` | `0.0000` |
| `BruteForce` | — | — | — | — | `—` | **0.9442** | `0.9610` | `0.9948` |
| `DDoS` | `0.8998` | `0.8905` | `0.8951` | `0.9614` | `40,316` | **0.9381** | `0.9555` | `0.9988` |
| `WebAttack` | — | — | — | — | `—` | **0.8862** | `0.8180` | `0.4429` |
| `DoS` | `0.9833` | `0.8289` | **0.8995** | `0.9602` | `23,800` | `0.8781` | `0.9194` | `0.9149` |
| `PortScan` | `0.9990` | `0.9722` | **0.9854** | `0.9985` | `85,653` | `0.8618` | `0.3778` | `0.3108` |
| `Infiltration` | `0.9979` | `0.9965` | **0.9972** | `0.9996` | `1,442` | `0.3362` | `0.2421` | `0.8571` (`n=7`) |
| **Macro / Pipeline** | `0.9447` | `0.9199` | **Macro `0.9310`** / **Pipe `0.9711`** | — | `249,379` | `0.8505` / `0.9423` | `0.7819` / `0.8333` | `0.6891` / — |

> **Honest Assessment & Remaining Limitations:**
> - **`v4` (46 PCAP-native features) vs `v3` (32 CSV+PCAP features):** Removing legacy-CSV zero-fill mixing and adding cross-flow/temporal/L2 features boosted **`Infiltration`** from `0.3362` (`v3`) to **`0.9972`** (`v4`), **`PortScan`** from `0.8618` to **`0.9854`**, **`DoS`** from `0.8781` to **`0.8995`**, **Macro F1** from `0.8505` to **`0.9310`**, and **Pipeline Binary F1** from `0.9423` to **`0.9711`** (`HybridResAE v2` attack OOD detection `84.41%`, `80.2x` ratio vs `54.92%`, `12.64x` in `v3`). `v3` remains complementary for `BruteForce` (`0.9442`) and `WebAttack` (`0.8862`), which were absent from the 39 raw PCAP Track 3 corpus.
> - **`v3` `Infiltration` (`F1 = 0.3362`):** In the 32-feature CSV+PCAP `v3` corpus, encrypted C2/exfiltration overlaps with normal HTTPS/DNS flow statistics (`5,771` Benign -> Infiltration; `5,748` Infiltration -> Benign). Suricata EVE rule correlation ([`docs/SURICATA_EVIDENCE_BRIDGE.md`](docs/SURICATA_EVIDENCE_BRIDGE.md)) remains essential alongside flow features.
> - **Unseen OOD & Untouched Enterprise PCAP Evaluation (`AIT-LDSv2`):**
>   - On `122,770` unseen `CICIoT2023`/`CICIoMT2024` spoofing/malformed flows (`DNS_Spoofing`, `MITM-ArpSpoofing`, `ARP_Spoofing`, `MQTT-Malformed_Data` — L2/application attacks mixed with IoT background traffic), Pipeline v2 flagged `21.20%` (`26,033`) as actionable (`16,899` known_attack, `6,288` human_review, `2,846` unknown_anomaly_review; Autoencoder flag rate `2.58%`).
>   - Running `scripts/eval_pcap.py` directly on 4 **100% untouched** `AIT-LDSv2` (`russellmitchell.zip`) PCAPs (`625,552` flows across `4.24M` packets at `12,630.2 flows/sec` end-to-end) routed `98,958` `benign`, `185,511` `known_attack`, `337,890` `unknown_anomaly_review`, and `3,193` `human_review`. Notably, `HybridResAE` surfaced **`151,877`** flows on `ait_dnsteal_exfil.pcap` (`60.2%`) and **`151,726`** flows on `ait_wpdiscuz_webattack.pcap` (`60.7%`) as `unknown_anomaly_review` (whereas the plain MLP flagged `<0.1%`), while also flagging `~52%` on the unseen `ait_webserver` enterprise topology — confirming both higher zero-day sensitivity and the necessity of site-local calibration & `shadow.py` validation before setting `production_approved: true`.

### 3. Historical Baselines (`candidate-unified-2017-2022-v2` & `candidate_cicids2017`)

- **`candidate-unified-2017-2022-v2` (`N = 1,161,492`, 19 captures 2017–2022):** Accuracy `0.9792`, Weighted F1 `0.9810`, Macro F1 `0.7819`, Pipeline binary F1 `0.8333`, AE `10.68x` (`benign_fpr 1.50%`, `attack_detection_rate 28.63%`).
- **`candidate_cicids2017` (`N = 406,663`, 8 captures 2017-only):** Accuracy `0.9848`, Weighted F1 `0.9854`, Macro F1 `0.6891`, `Bot` F1 `0.0000`, `PortScan` F1 `0.3108`, `WebAttack` F1 `0.4429`, AE `27.33x` (`benign_fpr 0.92%`, `attack_detection_rate 50.72%`).

### 4. Inspecting Saved Metrics Programmatically

```bash
python -c "import json; d=json.load(open('data/models/candidates/candidate-unified-2017-2024-v3/metrics.json')); print('Weighted F1:', d['classifier']['f1'], 'Macro F1:', d['classifier']['macro_f1'], 'Pipeline F1:', d['binary_attack_vs_benign']['pipeline']['f1'], 'AE ratio:', d['autoencoder']['attack_to_benign_ratio'])"
```

---

## Doctoral Comparative Evaluation Module (`H-ACD`)

[`backend/simulation/doctoral_benchmark.py`](backend/simulation/doctoral_benchmark.py) benchmarks the implemented `H-ACD` components (`SemanticGraphRAG` + `FormalSafetyVerifier` + `ActuatorRouter` in `simulation` mode) against the curated 100-scenario suite (`attack_suite.py`), comparing measured H-ACD metrics alongside deterministic analytical reference baselines (`Classical SOAR`, `Pure ML`, `Unguarded LLM`). Run via `tests/test_doctoral_empirical_benchmark.py` or `POST /api/simulation/doctoral-benchmark`.

---

## Quickstart

### Prerequisites
- Python `3.12+` (`pip install -r requirements.txt`)
- Optional development/audit tools: `pip install -r requirements-dev.txt`
- Optional local LLM (`llama-server` on `http://127.0.0.1:8080`) or cloud API key configured in **Settings**
- Optional datasets under `cyberguard/datasets/cicids2017_real/` and `data/datasets/` if retraining candidate bundles

### Start the Server

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Or on Linux/macOS / Windows:
- Linux: `bash run.sh`
- Windows double-click Admin launcher: `run.bat`

Open `http://127.0.0.1:8000` (API OpenAPI docs at `http://127.0.0.1:8000/docs`).

To point a local checkout at the unified 2017–2024 candidate bundle instead of the legacy `data/models/trained/` fallback, create `data/models/active_bundle.json`:

```json
{
  "schema_version": "cyberguard-active-bundle-v1",
  "bundle_path": "data/models/candidates/candidate-unified-2017-2024-v3"
}
```

### Independent PCAP Evaluation, Site-Local Calibration & Training

```bash
# Evaluate a candidate bundle directly on untouched PCAP/PCAPNG captures (32 or 46 features auto-detected)
python scripts/eval_pcap.py --bundle data/models/candidates/candidate-unified-cps-v4 --pcap path/to/capture.pcap --label PortScan

# Evaluate with per-flow ground-truth adapters (AIT-LDSv2 or CTU-13 .binetflow)
python scripts/eval_pcap.py --bundle data/models/candidates/candidate-unified-cps-v4 --pcap data/datasets/independent_pcap_eval --label-adapter ait_russellmitchell --filter-lan-noise

# Zero-backprop site-local Stage 4 Autoencoder recalibration from local benign PCAP traffic
python scripts/recalibrate_autoencoder.py --bundle data/models/candidates/candidate-unified-cps-v4 --pcap path/to/local_benign.pcap --output-bundle data/models/candidates/candidate-v4-sitelocal --train-fraction 0.5 --filter-lan-noise

# Track 3 (v4, 46-feature PCAP-native) cache preparation & training
python scripts/prepare_v4_pcap_caches.py
python scripts/train_unified_v4.py

# Extract 32-feature caches for external 2019-2024 datasets (CICIoMT2024, CICIoT2023 PCAPs, CICDDoS2019, IoT-23)
python scripts/prepare_external_caches.py

# Unified 2017-2024 Pipeline v2 (v3) candidate training & Stage 4 HybridResAE v2 upgrade
python scripts/train_unified_v3.py
python scripts/upgrade_ae_v3.py --bottleneck 12 --clusters 24 --epochs 40
```

---

## Verification & Quality Checks

```bash
# Full unit & integration test suite
python -m pytest -q

# Integrity, reproducibility & smoke verification
python verify.py

# Static bytecode, dependency health, and security checks
python -m compileall -q backend cyberguard scripts tests verify.py
python -m pip check
python -m bandit -r backend cyberguard -x "*/tests/*" -f txt
```

---

## Documentation Index

- [`docs/API_V2.md`](docs/API_V2.md) — REST contracts (`/api/detect/*`, `/api/events/suricata/*`, `/api/operations/*`, `/api/mitre/*`)
- [`docs/INDEPENDENT_EVALUATION.md`](docs/INDEPENDENT_EVALUATION.md) — Intake manifests, fingerprint sidecars, and cryptographic metric bindings
- [`docs/SURICATA_EVIDENCE_BRIDGE.md`](docs/SURICATA_EVIDENCE_BRIDGE.md) — Suricata EVE v1 schema and ATT&CK rule provenance
- [`docs/SECURITY_KNOWLEDGE_ARCHITECTURE.md`](docs/SECURITY_KNOWLEDGE_ARCHITECTURE.md) — ATT&CK, D3FEND, KEV/EPSS/OSV sync & triage/risk scoring
- [`docs/LIVE_INGESTION_DESIGN.md`](docs/LIVE_INGESTION_DESIGN.md) — Implemented ingestion surfaces & Zeek `conn.log` adapter specification
- [`docs/SMART_LOG_ARCHITECTURE_AR.md`](docs/SMART_LOG_ARCHITECTURE_AR.md) — Arabic Smart Log & guarded decision architecture reference
- [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`CITATION.cff`](CITATION.cff)

---

## Authors & License

Developed at the **Department of Mechatronics Engineering, College of Engineering, University of Basrah** by **Sajjad Raad Abdul-Sahib**, **Haidar Dhafir Talib**, and **Sajjad Laith Abdul-Amir** ([`CITATION.cff`](CITATION.cff)), based on baseline research by **Zainab Salem Aziz** (University of Basra). Released under the Apache License 2.0 ([`LICENSE`](LICENSE)).
