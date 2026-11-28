# CyberGuard — Hybrid Real-Time Intrusion Detection & Guarded Containment (RT-IDS)

**University of Basrah — College of Engineering — Department of Mechatronics Engineering**

CyberGuard (RT-IDS) is an offline-first, hybrid intrusion detection and guarded security analysis platform. It combines a 4-stage network flow detection pipeline (schema/normalization, statistical Z-score evidence, GPU/CPU XGBoost multi-class classification, and a PyTorch autoencoder for unknown-anomaly detection), Suricata EVE ingestion, local MITRE ATT&CK / D3FEND / KEV / EPSS / OSV context, advisory LLM reasoning, and a formally checked `simulation`-by-default response gate.

---

## Architecture Overview

1. **Detection Pipeline v2 ([`backend/detection/`](backend/detection/))**
   - **Stage 1 — Schema & Normalization ([`features.py`](backend/detection/features.py), [`normalizer.py`](backend/detection/normalizer.py)):** Validates 32 canonical flow features (`FlowSchemaValidator`, fail-closed on unsupported or malformed rows) with microsecond durations. `Normalizer` applies signed `log1p` compression (`log_transform_skewed=True`) on 9 heavy-tailed volumetric flow features (`VOLUMETRIC_INDICES`), followed by `RobustScaler` standardization and `[-50, 50]` clipping.
   - **Stage 2 — Known-Attack Classifier ([`classifier.py`](backend/detection/classifier.py)):** Multi-class XGBoost model evaluated on **every** accepted flow row (Pipeline v2 classifier-first invariant).
   - **Stage 3 — Statistical Evidence ([`statistical.py`](backend/detection/statistical.py)):** Benign-fitted Z-score deviation evidence (`threshold` calibrated on held-out benign `p99`). Discrete protocol flags with zero training variance clamp safely to `<= 2.0` rather than poisoning scores; Z-score evidence never short-circuits known-attack classification.
   - **Stage 4 — Autoencoder Unknown-Anomaly Detector ([`autoencoder.py`](backend/detection/autoencoder.py)):** Symmetric PyTorch autoencoder (`N -> 64 -> 32 -> 16 -> 32 -> 64 -> N`) trained exclusively on normalized benign flows with threshold calibrated via held-out validation empirical quantile (99.0th percentile).
   - **Deterministic Routing ([`router.py`](backend/detection/router.py)):** Routes each flow explicitly to `known_attack`, `unknown_anomaly_review`, `human_review`, or `benign` without silently dropping low-confidence rows.

2. **Ingestion & Evidence Sources**
   - **Flow Record Uploads (`POST /api/detect/upload`):** Supports `.csv`, `.tsv`, `.json`, `.ndjson`, and `.jsonl` (enforcing duplicate JSON key checks and row/byte bounds).
   - **Suricata EVE Bridge (`POST /api/events/suricata/*`):** Bounded EVE ingestion (`cyberguard-security-event-v1`) with strict ATT&CK rule metadata provenance (`docs/SURICATA_EVIDENCE_BRIDGE.md`).
   - **Live Sniffer Worker ([`live_sniffer.py`](backend/detection/live_sniffer.py), [`live_worker.py`](backend/detection/live_worker.py)):** Optional live capture worker under `/api/detect/live/*` supporting IPv4 (TCP/UDP/ICMP) flow aggregation; refuses autonomous containment unless the active bundle is `production_approved=true` and Dual/Two-Person approval holds.
   - **Independent PCAP Flow Extractor & Evaluator ([`pcap_extractor.py`](backend/detection/pcap_extractor.py), [`eval_pcap.py`](scripts/eval_pcap.py)):** Streaming `.pcap` / `.pcapng` / `.pcap.gz` -> 32 canonical flow features (`FlowRecord` parity with `live_sniffer.py`) plus `cyberguard-feature-fingerprints-jsonl-v1` sidecar export for untouched PCAP validation under [`docs/INDEPENDENT_EVALUATION.md`](docs/INDEPENDENT_EVALUATION.md).
   - **Future Adapter:** Zeek `conn.log` JSON schema specification ([`docs/LIVE_INGESTION_DESIGN.md`](docs/LIVE_INGESTION_DESIGN.md)) — design only, not yet implemented.

3. **Security Knowledge, Safety Gate & Advisory Response**
   - **Local Knowledge Graph ([`backend/mitre/`](backend/mitre/), [`backend/intelligence/`](backend/intelligence/)):** Synchronized Enterprise ATT&CK v19.1 (`enterprise-attack-v19.1.json`, 697 active techniques), D3FEND v1.5.0 (272 defensive techniques, 4,154 inferred relationships), plus CISA KEV, FIRST EPSS, and OSV caches.
   - **Advisory Reasoning ([`backend/decision/`](backend/decision/), [`backend/llm/`](backend/llm/)):** Constrained JSON schema over bounded Smart Logs (`Foundation-Sec-8B` / `RedSage-8B` via local `llama-server` or remote OpenAI-compatible API) with deterministic policy fallback.
   - **Formally Verified Actuator Gate ([`backend/safety/formal_verifier.py`](backend/safety/formal_verifier.py), [`backend/actuators/router.py`](backend/actuators/router.py)):** Verifies safety invariants ($I_1$ protected hosts/services, $I_2$ D3FEND action conformance, $I_3$ atomic HMAC-SHA256 rollback receipts, $I_4$ proportionality) via an embedded **Z3 SMT solver** (`z3-solver`, with SymPy fallback) + SMT-LIB2 certificates, defaults to `simulation` mode, and blocks live enforcement when the bundle is `evaluation_only` or lacks a distinct Two-Person approver (`CG_LIVE_APPROVER_ID`).

---

## Model Bundles & Honest Verification State

CyberGuard separates committed fallback fixtures from full-dataset candidate bundles ([`backend/detection/bundles.py`](backend/detection/bundles.py), [`backend/detection/integrity.py`](backend/detection/integrity.py)):

| Bundle Path | Scope & Status | Notes |
|---|---|---|
| [`data/models/trained/`](data/models/trained/) | 4 classes (`Benign`, `Bot`, `DDoS`, `PortScan`), `production_approved: false` | Committed legacy synthetic-shape fallback bundle used when `data/models/active_bundle.json` is absent (default on fresh clones). |
| [`data/models/candidates/candidate-unified-2017-2022-v2/`](data/models/candidates/candidate-unified-2017-2022-v2/) | 8 classes (`Benign`, `Bot`, `BruteForce`, `DDoS`, `DoS`, `Infiltration`, `PortScan`, `WebAttack`), `production_approved: false` (`candidate_status: shadow_only_not_promoted`) | **Latest Pipeline v2 candidate:** trained jointly across 19 verified captures (CICIDS2017 + CSE-CIC-IDS2018 + HIKARI-2021 + HIKARI-2022) on the 32 canonical flow features. Remains `production_approved: false` pending independent PCAP evaluation & shadow promotion. |
| [`data/models/candidate_cicids2017/`](data/models/candidate_cicids2017/) | 8 classes, `production_approved: false` (`evaluation_only: true`) | Legacy single-year CICIDS2017 baseline bundle retained for historical comparison (`Macro F1 = 0.6891`, `Bot = 0.0000`). |

Promotion to `production_approved: true` requires passing independent intake, untouched PCAP evaluation, and `cyberguard-shadow-report-v3` validation under [`docs/INDEPENDENT_EVALUATION.md`](docs/INDEPENDENT_EVALUATION.md) plus explicit human approval via `backend/detection/promote.py`.

---

## Measured Unified Benchmark (`candidate-unified-2017-2022-v2`, Pipeline v2)

Trained via `python scripts/train_unified_ids.py` across **19 verified captures** combining **CICIDS2017** (8 CSVs), **CSE-CIC-IDS2018** (9 CSVs), **HIKARI-2021** (555,278 encrypted flows), and **HIKARI-2022** (228,253 encrypted flows) using **only the 32 canonical flow features** (microsecond durations normalized across datasets):

- **Capture-Disjoint Forward-in-Time Split & Global Deduplication (`split` in [`metrics.json`](data/models/candidates/candidate-unified-2017-2022-v2/metrics.json)):**
  - Raw records across 60/20/20 partitions: **Train** `7,022,942` · **Calibration** `2,340,984` · **Final Held-Out Test** `2,341,004`.
  - After global label-independent exact + near feature-only deduplication (`training -> calibration -> final_test`):
    - **Train:** `4,318,004` unique flows (`1,297,080` sampled fit rows: `600,000` Benign + `697,080` Attacks)
    - **Calibration:** `1,241,886` unique flows (`1,111,051` Benign + `130,835` Attacks)
    - **Held-Out Test (`N`):** `1,161,492` unique flows (`1,058,198` Benign + `103,294` Attacks)

### 1. Stage-Level ML Results (Held-Out Test Partition, `N = 1,161,492`)

| Detector / Component | Weighted F1 | Macro F1 | Precision | Recall | Batch Latency (ms/flow) | Notes |
|---|---:|---:|---:|---:|---:|---|
| **XGBoost Classifier** (`8 classes`) | **0.9810** | **0.7819** | **0.9837** | **0.9792** | `0.001163` | Accuracy `0.9792`, 10-bin ECE `0.016988`, calibrated `conf >= 0.82` |
| **Full Pipeline v2 (Binary Attack vs Benign)** | — | — | **0.7636** | **0.9170** | `0.002617` | Binary Attack **F1 = `0.8333`**, Benign FPR `2.77%` (`0.027716`) |
| **Statistical Z-Score** (calibrated `thr=8.0986`) | — | — | `0.6890` | `0.1326` | `0.001222` | Binary Attack F1 `0.2224`; independent anomaly evidence only |
| **Isolation Forest Baseline** (`n=50,000` sample) | — | — | `0.6932` | `0.1604` | `0.003361` | Binary Attack F1 `0.2605`; classical unsupervised baseline |
| **Deep Autoencoder (OOD)** | — | — | — | — | `0.000231` | Mean Benign err `0.1079` vs Attack err `1.1519` (**10.68x ratio**) |

- **Autoencoder OOD Calibration:** Empirical `99.0`th validation percentile threshold = `1.191`. On held-out test flows: benign false-positive rate = `1.50%` (`0.014988`), attack OOD flag rate = `28.63%` (`0.286328`).
- **Combined Vectorized ML Inference:** `0.002617 ms/flow` (`382,173.6 flows/sec` batch computation in `metrics.json`; HTTP `/upload` latency includes CSV/JSON parsing and database persistence overhead).
- **Routing Breakdown (`N = 1,161,492`):** `benign`: `1,037,438` · `known_attack`: `86,477` · `unknown_anomaly_review`: `21,633` · `human_review`: `15,944`.

### 2. Per-Class XGBoost Classifier Breakdown (`N = 1,161,492` vs Historical `candidate_cicids2017`)

| Class | Precision | Recall | F1 (`unified-v2`) | PR-AUC | Test Support | Historical `candidate_cicids2017` F1 (`N=406,663`) |
|---|---:|---:|---:|---:|---:|---:|
| `Bot` | `0.9921` | `0.9932` | **0.9927** | `0.9987` | `28,490` | `0.0000` (`support=113`) |
| `Benign` | `0.9887` | `0.9895` | **0.9891** | `0.9974` | `1,058,198` | `0.9931` (`support=344,984`) |
| `BruteForce` | `0.9684` | `0.9536` | **0.9610** | `0.9948` | `2,155` | `0.9948` (`support=1,453`) |
| `DDoS` | `0.9947` | `0.9192` | **0.9555** | `0.9332` | `25,611` | `0.9988` (`support=23,418`) |
| `DoS` | `0.9975` | `0.8527` | **0.9194** | `0.9899` | `38,421` | `0.9149` (`support=36,190`) |
| `WebAttack` | `0.7333` | `0.9247` | **0.8180** | `0.9412` | `877` | `0.4429` (`support=107`) |
| `PortScan` | `0.2427` | `0.8517` | **0.3778** | `0.7688` | `391` | `0.3108` (`support=391`) |
| `Infiltration` | `0.1906` | `0.3316` | **0.2421** | `0.1582` | `7,349` | `0.8571` (`support=7`) |

> **Known Remaining Bottlenecks (Tracked for Next Training Iteration):**
> 1. **`PortScan` (`F1 = 0.3778`):** Only `1,314` unique training rows (`CSE-CIC-IDS2018` lacks PortScan), with `1,019` `DoS` flows misclassified as `PortScan`.
> 2. **`Infiltration` (`F1 = 0.2421`):** Strong overlap with encrypted `Benign` traffic (`10,338` Benign -> Infiltration, `4,889` Infiltration -> Benign) using pure flow statistics alone; cross-layer Suricata rule evidence ([`docs/SURICATA_EVIDENCE_BRIDGE.md`](docs/SURICATA_EVIDENCE_BRIDGE.md)) complements flow classification.
> 3. **Autoencoder OOD Recall (`28.63%`):** Wider encrypted benign diversity (HIKARI + IDS2018) with a `200,000`-row benign sample and compact `64 -> 32 -> 16` bottleneck lowered OOD attack flagging from `50.72%` (CICIDS2017-only) to `28.63%`.

### 3. Historical Single-Year Baseline (`candidate_cicids2017`, `N = 406,663`)

For historical reference, the CICIDS2017-only bundle (`python scripts/train_cicids2017.py`, `2,830,743` raw -> `2,096,811` deduplicated: Train `1,292,227`, Cal `397,921`, Test `406,663`) achieved:
- **Classifier:** Weighted F1 `0.9854`, Macro F1 `0.6891`, Accuracy `0.9848`, 10-bin ECE `0.012694` (`Bot` F1 = `0.0000`, `WebAttack` F1 = `0.4429`, `PortScan` F1 = `0.3108`).
- **Autoencoder OOD:** `p99` threshold `0.9745`, Benign FPR `0.92%`, Attack OOD rate `50.72%` (`27.33x` attack/benign error ratio).

### 4. Inspecting Saved Metrics Programmatically

```bash
python -c "import json; d=json.load(open('data/models/candidates/candidate-unified-2017-2022-v2/metrics.json')); print('Weighted F1:', d['classifier']['f1'], 'Macro F1:', d['classifier']['macro_f1'], 'Pipeline F1:', d['binary_attack_vs_benign']['pipeline']['f1'], 'AE ratio:', d['autoencoder']['attack_to_benign_ratio'])"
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
- Windows elevated sniffer mode: `run_admin.bat`

Open `http://127.0.0.1:8000` (API OpenAPI docs at `http://127.0.0.1:8000/docs`).

To point a local checkout at the unified 8-class candidate bundle instead of the legacy `data/models/trained/` fallback, create `data/models/active_bundle.json`:

```json
{
  "schema_version": "cyberguard-active-bundle-v1",
  "bundle_path": "data/models/candidates/candidate-unified-2017-2022-v2"
}
```

### Independent PCAP Evaluation & Retraining

```bash
# Evaluate a candidate bundle directly on untouched PCAP/PCAPNG captures (extracts the 32 canonical features)
python scripts/eval_pcap.py --bundle data/models/candidates/candidate-unified-2017-2022-v2 --pcap path/to/capture.pcap --label PortScan

# Multi-year 2017+2018+2021+2022 Pipeline v2 candidate training (requires local CSVs under data/datasets/)
python scripts/train_unified_ids.py

# Legacy CICIDS2017-only retraining
python scripts/train_cicids2017.py

# Recalibrate Autoencoder threshold only (requires compatible existing Normalizer)
python scripts/recalibrate_autoencoder.py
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
python -m bandit -r backend cyberguard scripts -x "*/tests/*" -f txt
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

Developed at the **Department of Mechatronics Engineering, College of Engineering, University of Basrah** by **Sajjad Raad Abdul-Sahib**, **Haidar Dhafir Talib**, and **Sajjad Laith Abdul-Amir** ([`CITATION.cff`](CITATION.cff)). Released under the MIT License ([`LICENSE`](LICENSE)).
