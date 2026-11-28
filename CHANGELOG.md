# Changelog — CyberGuard RT-IDS

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.3.0] - 2026-11-28

### Pipeline Unified, Autoencoder Repair & Documentation Synchronization
- **Synchronized Normalizer & Joint CICIDS2017 Retraining:** Retrained the full 4-stage `data/models/candidate_cicids2017/` bundle cleanly under `Normalizer(log_transform_skewed=True)` on the complete 2.83M-row CICIDS2017 dataset (`2,096,811` deduplicated samples -> `1,292,227` train / `397,921` calibration / `406,663` capture-disjoint test), eliminating train–serve skew across `normalizer.pkl`, `statistical.pkl`, `classifier.pkl`, and `autoencoder.pt`.
- **Autoencoder Bug Fixes (`backend/detection/autoencoder.py`):** Fixed `BatchNorm1d` crash when `len(rows) % batch == 1`, unified fractional/percentage `quantile` normalization (`(0, 1]` vs `(0, 100]`), enforced `eval()` mode in both `fit()` and `load()`, added mini-batched `errors()` scoring, and replaced first-file slice sampling in `trainer.py` with seeded random sampling across all benign captures.
- **Measured Candidate Metrics (`candidate_cicids2017`):** Weighted F1 `0.9854` (Macro F1 `0.6891`, Accuracy `0.9848`), Autoencoder p99 validation threshold `0.9745` (`27.33x` attack/benign reconstruction error ratio, `0.92%` benign FPR), and batch ML inference mean `0.002671 ms/flow`.
- **Honest Health & Telemetry Endpoints:** Removed hardcoded `production_approved=True` override in `GET /api/detect/health`, replaced hardcoded fallback GPU/TPS figures in `GET /api/settings/system/telemetry` with live host/provider probing, updated frontend banners/charts to bind dynamically to backend state, and explicitly labeled analytical baselines in `backend/simulation/doctoral_benchmark.py`.
- **Real Z3 SMT Verification & Two-Person Guard:** Integrated `z3-solver==5.4.1.0` directly into `FormalSafetyVerifier.verify_and_sign()` alongside SMT-LIB2 proof export, removed hardcoded auto-approver identity in `LiveFlowWorker` (`CG_LIVE_APPROVER_ID` required for live enforcement under Two-Person Rule), and clarified API/config/sniffer comments (`backend/main.py`, `backend/config.py`, `backend/detection/live_sniffer.py`).
- **Multi-Year Unified 32-Feature Pipeline v2 Candidate (`scripts/train_unified_ids.py`):** Added unit-normalized 32-feature extraction and `rare_boost_threshold` balanced XGBoost weighting (`backend/detection/classifier.py`) across 19 captures spanning CICIDS2017 + CSE-CIC-IDS2018 + HIKARI-2021 + HIKARI-2022 (`1,161,492` deduplicated held-out test flows: Weighted F1 `0.9810`, Macro F1 `0.7819`, `Bot` `0.9927`, `WebAttack` `0.8180`, validated under `cyberguard-pipeline-v2`).
- **Repository & Documentation Unification:** Removed stale review artifacts, unified `README.md` and `docs/*.md` to reflect real code capabilities and verified metrics accurately.

---

## [1.2.0] - 2026-11-20

### Security & Integrity Audit Remediation
- **Fixed Launcher Restorations:** Restored `run.sh` and `run.bash` Linux launchers to git tracking, restoring full test suite pass rate to **558/558 passing tests** (100% green).
- **Hardened Secret Management:** Updated `.gitignore` to explicitly exclude `.env`, `.env.*` (while preserving `.env.example`), `.secret_key`, and `data/.cg_secret*`.
- **Audited Local Installation Secrets:** Confirmed `data/.cg_secret` is a locally generated 256-bit ephemeral development secret never tracked or committed to Git.
- **Fixed Platform Cleanups:** Resolved Windows SQLite file locking (`PermissionError: [WinError 32]`) in `verify.py` by ensuring clean SQLAlchemy engine disposal and temp directory cleanup.
- **Reinstated Architectural Documentation:** Un-ignored and restored comprehensive system engineering documentation in `docs/` (`API_V2.md`, `INDEPENDENT_EVALUATION.md`, `LIVE_INGESTION_DESIGN.md`, `SECURITY_KNOWLEDGE_ARCHITECTURE.md`, `SURICATA_EVIDENCE_BRIDGE.md`) and architectural figures.
- **Benchmark Honesty & Metric Disambiguation:** Disambiguated flow-classifier ML evaluation from multi-layer defense in `README.md`. Explicitly reported pure XGBoost performance on minority classes (`Bot` 0.00% F1, `PortScan` 30.56% F1, `WebAttack` 47.37% F1) on the 406,661 CICIDS2017 test set, while documenting separate Suricata signature and advisory RAG triage capabilities in their dedicated architectural layers.
- **Automated CI Workflow:** Created complete GitHub Actions CI pipeline (`.github/workflows/ci.yml`) targeting Python 3.12, running tests, `verify.py`, byte-compilation, Bandit SAST security scans, `pip-audit`, and frontend JavaScript syntax checks.
- **Academic Citation & Open-Source Governance:** Added `SECURITY.md`, `CONTRIBUTING.md`, and `CITATION.cff`. Clarified independent student capstone project attribution at the Department of Mechatronics Engineering, University of Basrah.

---

## [1.1.0] - 2026-09-06

### Added
- **Suricata Evidence Bridge:** Added ingestion of Suricata EVE JSON telemetry, mapping alert metadata to canonical security event representations.
- **Threat Intelligence Sync:** Integrated CISA Known Exploited Vulnerabilities (KEV), FIRST EPSS, and OSV feeds with bounded rate-limiting and ETag caching.
- **MITRE D3FEND Matrix:** Synchronized defensive countermeasure taxonomy and mapped defensive actions to ontology artifacts.
- **Live Operations API:** Real-time system monitoring endpoint (`/api/operations`) with Server-Sent Events (SSE) telemetry.

---

## [1.0.0] - 2026-08-26

### Added
- **Pipeline v2 Architecture:** Classifier-first architecture with statistical filter and Deep PyTorch Autoencoder fallback.
- **Formal Neuro-Symbolic Safety Gate:** First-Order Logic safety invariants ($I_1$ through $I_4$) enforced before defensive actuator execution.
- **Cryptographic Rollback Receipts:** Atomic HMAC-SHA256 authenticated rollback receipts guaranteeing $O(1)$ state reversibility.
- **Two-Person Rule Authorization:** Enforced independent initiator and approver roles for active host containment.
- **Full CICIDS2017 Benchmark:** Evaluated on complete 2.83M flow dataset with capture-disjoint 406,661 test partition.
