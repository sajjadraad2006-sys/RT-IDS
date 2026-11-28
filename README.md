# CyberGuard — Hybrid Real-Time Intrusion Detection & Guarded Containment (RT-IDS)

**University of Basrah — College of Engineering — Department of Mechatronics Engineering**

CyberGuard (RT-IDS) is an offline-first, hybrid intrusion detection and guarded security analysis platform. It combines a 4-stage network flow detection pipeline (schema/normalization, statistical Z-score evidence, GPU/CPU XGBoost multi-class classification, and a PyTorch autoencoder for unknown-anomaly detection), Suricata EVE ingestion, local MITRE ATT&CK / D3FEND / KEV / EPSS / OSV context, advisory LLM reasoning, and a formally checked `simulation`-by-default response gate.

---

## Architecture Overview

1. **Detection Pipeline v2 ([`backend/detection/`](backend/detection/))**
   - **Stage 1 — Schema & Normalization ([`features.py`](backend/detection/features.py), [`normalizer.py`](backend/detection/normalizer.py)):** Validates 32 canonical flow features (`FlowSchemaValidator`, fail-closed on unsupported or malformed rows). `Normalizer` applies signed `log1p` compression (`log_transform_skewed=True`) on 9 heavy-tailed volumetric flow features (`VOLUMETRIC_INDICES`), followed by `StandardScaler` standardization and `[-50, 50]` clipping.
   - **Stage 2 — Known-Attack Classifier ([`classifier.py`](backend/detection/classifier.py)):** Multi-class XGBoost model evaluated on **every** accepted flow row (Pipeline v2 classifier-first invariant).
   - **Stage 3 — Statistical Evidence ([`statistical.py`](backend/detection/statistical.py)):** Benign-fitted Z-score deviation evidence (`threshold=3.0`). Discrete protocol flags with zero training variance clamp safely to zero rather than poisoning scores; Z-score evidence never short-circuits known-attack classification.
   - **Stage 4 — Autoencoder Unknown-Anomaly Detector ([`autoencoder.py`](backend/detection/autoencoder.py)):** Symmetric PyTorch autoencoder (`N -> 64 -> 32 -> 16 -> 32 -> 64 -> N`) trained exclusively on normalized benign flows with threshold calibrated via held-out validation empirical quantile (99.0th percentile).
   - **Deterministic Routing ([`router.py`](backend/detection/router.py)):** Routes each flow explicitly to known attack, unknown-anomaly review, or benign observation without silently dropping low-confidence rows.

2. **Ingestion & Evidence Sources**
   - **Flow Record Uploads (`POST /api/detect/upload`):** Supports `.csv`, `.tsv`, `.json`, `.ndjson`, and `.jsonl` (enforcing duplicate JSON key checks and row/byte bounds).
   - **Suricata EVE Bridge (`POST /api/events/suricata/*`):** Bounded EVE ingestion (`cyberguard-security-event-v1`) with strict ATT&CK rule metadata provenance (`docs/SURICATA_EVIDENCE_BRIDGE.md`).
   - **Live Sniffer Worker ([`live_sniffer.py`](backend/detection/live_sniffer.py), [`live_worker.py`](backend/detection/live_worker.py)):** Optional live capture worker under `/api/detect/live/*` supporting IPv4 (TCP/UDP/ICMP) flow aggregation; refuses autonomous containment unless the active bundle is `production_approved=true` and Dual/Two-Person approval holds.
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
| [`data/models/candidate_cicids2017/`](data/models/candidate_cicids2017/) | 8 classes (`Benign`, `Bot`, `BruteForce`, `DDoS`, `DoS`, `Infiltration`, `PortScan`, `WebAttack`), `production_approved: false` (`evaluation_only: true`) | Jointly trained on the full 2.83M CICIDS2017 capture set with unified `Normalizer(log_transform_skewed=True)`. Activate locally via `data/models/active_bundle.json` (gitignored). |

Promotion to `production_approved: true` requires separate independent intake & shadow validation under [`docs/INDEPENDENT_EVALUATION.md`](docs/INDEPENDENT_EVALUATION.md) and explicit promotion via `backend/detection/promote.py`.

---

## Measured CICIDS2017 Candidate Benchmark (`candidate_cicids2017`)

Trained via `python scripts/train_cicids2017.py` on the verified 8-CSV CICIDS2017 dataset:

- **Dataset Deduplication & Capture-Disjoint Split (`split` in [`metrics.json`](data/models/candidate_cicids2017/metrics.json)):**
  - Raw records: `2,830,743` -> after near/exact feature-only deduplication: `2,096,811` rows (`733,932` duplicates removed).
  - Capture-disjoint partitions: **Train** `1,292,227` · **Calibration** `397,921` · **Held-out Test** `406,663`.

### 1. Stage-Level ML Results (Held-Out Test Partition, `N = 406,663`)

| Detector / Component | Weighted F1 | Macro F1 | Precision | Recall | Batch Latency (ms/flow) | Notes |
|---|---:|---:|---:|---:|---:|---|
| **XGBoost Classifier** | **0.9854** | **0.6891** | **0.9877** | **0.9848** | `0.001917` | Accuracy `0.9848`, 10-bin ECE `0.012694` |
| **Statistical Z-Score** (`k=3.0`) | `0.6503` | — | `0.7149` | `0.5965` | `0.000508` | Unsupervised anomaly evidence only |
| **Isolation Forest Baseline** (`n=10,000` sample) | `0.6683` | — | `0.7685` | `0.5912` | `0.002787` | Classical unsupervised baseline |
| **Deep Autoencoder (OOD)** | — | — | — | — | `0.000246` | Mean Benign err `0.0727` vs Attack err `1.9871` (**27.33x ratio**) |

- **Autoencoder OOD Calibration:** Empirical `99.0`th validation percentile threshold = `0.9745`. On held-out test flows: benign false-positive rate = `0.92%` (`3,173 / 344,984`), unknown-anomaly detection rate across held-out attack rows = `50.72%` (`31,281 / 61,679`).
- **Combined Vectorized ML Inference:** `0.002671 ms/flow` (`374,458.8 flows/sec` batch computation in `metrics.json`; HTTP `/upload` latency includes CSV/JSON parsing and database persistence overhead).

### 2. Per-Class XGBoost Classifier Breakdown (Capture-Disjoint Test)

| Class | Precision | Recall | F1 | PR-AUC | Test Support |
|---|---:|---:|---:|---:|---:|
| `Benign` | `0.9872` | `0.9991` | **0.9931** | `0.9998` | `344,984` |
| `DDoS` | `0.9997` | `0.9979` | **0.9988** | `0.9991` | `23,418` |
| `BruteForce` | `0.9959` | `0.9938` | **0.9948** | `1.0000` | `1,453` |
| `DoS` | `0.9977` | `0.8448` | **0.9149** | `0.9912` | `36,190` |
| `Infiltration` | `0.8571` | `0.8571` | **0.8571** | `0.8651` | `7` |
| `WebAttack` | `0.3584` | `0.5794` | **0.4429** | `0.4402` | `107` |
| `PortScan` | `0.1901` | `0.8517` | **0.3108** | `0.7663` | `391` |
| `Bot` | `0.0000` | `0.0000` | **0.0000** | `0.0053` | `113` |

> **Transparency note:** Under strict capture-group separation (`Friday-WorkingHours-Morning` holds only `113` unique Botnet ARES test rows and other small capture-specific minorities), pure tabular flow classification misses `Bot` on the held-out capture despite `0.9854` weighted F1 overall. Cross-layer Suricata rule evidence ([`docs/SURICATA_EVIDENCE_BRIDGE.md`](docs/SURICATA_EVIDENCE_BRIDGE.md)) and advisory triage operate alongside flow telemetry.

### 3. Unified Multi-Year Candidate Benchmark (`2017 + 2018 + 2021 + 2022`, Pipeline v2)

For broader generalization across modern encrypted traffic, Botnets, and multi-year Web/DoS vectors using the same **32 canonical flow features** (`scripts/train_unified_ids.py`), CyberGuard was also trained and evaluated across **19 verified captures** combining **CICIDS2017** (8 CSVs), **CSE-CIC-IDS2018** (9 CSVs including `Bot` and `Infiltration`), **HIKARI-2021**, and **HIKARI-2022** (with HIKARI seconds/timedelta durations normalized to microseconds and forward-in-time 60/20/20 per-class capture splits + global label-independent deduplication):

- **Deduplicated Partitions:** **Train** `4,318,004` (`1,297,080` sampled fit rows: `600,000` Benign + `697,080` Attacks) · **Calibration** `1,241,886` · **Held-out Test** `1,161,492` (`cyberguard-pipeline-v2`, `cyberguard-routing-v2`).
- **Held-Out Test Results (`N = 1,161,492`):**
  - **Accuracy:** `0.9792` · **Weighted F1:** `0.9810` · **Macro F1:** `0.7819` (+0.0928 over CICIDS2017-only)
  - **Per-Class F1:** `Bot` **`0.9927`** · `Benign` **`0.9891`** · `BruteForce` **`0.9610`** · `DDoS` **`0.9555`** · `DoS` **`0.9194`** · `WebAttack` **`0.8180`** · `PortScan` `0.3778` · `Infiltration` `0.2421`
  - **Pipeline Binary Attack Detection:** F1 **`0.8333`** (`precision 0.7636`, `recall 0.9170`) vs Statistical Z-Score (`F1 0.2224`) and Isolation Forest (`F1 0.2605`)
  - **Autoencoder OOD:** `10.68x` attack/benign error ratio (`p99 threshold = 1.1910`, benign mean `0.1079` vs attack mean `1.1519`, benign FPR `1.50%`)

### 4. Inspecting Saved Metrics Programmatically

```bash
python -c "import json; d=json.load(open('data/models/candidate_cicids2017/metrics.json')); print('Weighted F1:', d['classifier']['f1'], 'Macro F1:', d['classifier']['macro_f1'], 'AE ratio:', d['autoencoder']['attack_to_benign_ratio'])"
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
- Optional CICIDS2017 CSVs under `cyberguard/datasets/cicids2017_real/` if retraining the full bundle

### Start the Server

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Or on Linux/macOS / Windows:
- Linux: `bash run.sh`
- Windows elevated sniffer mode: `run_admin.bat`

Open `http://127.0.0.1:8000` (API OpenAPI docs at `http://127.0.0.1:8000/docs`).

To point a local checkout at the rebuilt 8-class `candidate_cicids2017` bundle instead of the legacy `data/models/trained/` fallback, create `data/models/active_bundle.json`:

```json
{
  "schema_version": "cyberguard-active-bundle-v1",
  "bundle_path": "data/models/candidate_cicids2017"
}
```

### Retraining & Recalibration

```bash
# Full joint retraining across all 4 stages on CICIDS2017 (recommended whenever Normalizer changes)
python scripts/train_cicids2017.py

# Multi-year 2017+2018+2021+2022 Pipeline v2 candidate training (requires downloaded CSE-CIC-IDS2018 & HIKARI CSVs under data/datasets/)
python scripts/train_unified_ids.py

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

# Static bytecode, frontend JS syntax, and security checks
python -m compileall -q backend cyberguard tests verify.py
for f in frontend/js/*.js; do node --check "$f"; done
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

Developed at the **Department of Mechatronics Engineering, College of Engineering, University of Basrah** by **Sajjad Raad Abdul-Sahib**, **Haidar Dhafir Talib**, and **Sajjad Laith Abdul-Amir** ([`CITATION.cff`](CITATION.cff)). Released under the MIT License ([`LICENSE`](LICENSE)).
