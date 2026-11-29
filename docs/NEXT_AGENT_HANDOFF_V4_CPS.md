# Next AI Agent Handoff Report — CyberGuard (RT-IDS) `v4` & Cyber-Physical Security (CPS) Track

**Repository:** `c:\Users\wwwsa\OneDrive\Desktop\sec` (`https://github.com/sajjadraad2006-sys/RT-IDS.git`, branch `main`)  
**Current Verified Commit:** `c74f78d` (`main`, clean working tree in sync with `origin/main`)  
**Department / Domain Focus:** University of Basrah — Mechatronics Engineering. This project's primary research and engineering focus is **Cyber-Physical Security (CPS / OT / ICS / IoT)** with neuro-symbolic formal safety gating (`Z3` invariants), NOT just generic IT flow classification.  
**Last Verified Baseline Date:** 2026-11-28

---

## 1. Executive Mission for the Next Agent

You are picking up immediately after **`candidate-unified-2017-2024-v3`** (32 canonical flow features, `XGBoost` multi-class classifier + upgraded Stage 4 **`HybridResAE`** residual denoising autoencoder with latent Mahalanobis scoring).

Your objective is to advance the detection & CPS stack along **four concrete fronts**:
1. **Fix Stage 4 OOD & Cross-Topology Drift (`HybridResAE` v2):** Tighten the autoencoder bottleneck (`24` -> `10–12`), replace the single global benign Gaussian center with **Multi-Centroid Mahalanobis** (`16–32` clusters), and add fast site-local benign recalibration.
2. **Establish Labeled Untouched PCAP Ground-Truth Benchmarks:** Extract ground-truth labels from already-downloaded `AIT-LDSv2` (`russellmitchell.zip`) and `CTU-13` archives (`1.86 GB`) so `scripts/eval_pcap.py` reports exact Precision/Recall/F1 instead of `ground_truth_label: null`.
3. **Execute Track 3 — Expand Features from `32` to `46` (`v4` PCAP-Native Schema):** Add `8` temporal/cross-flow context features + `6` L2/OT-ICS/CPS physical-state features in `pcap_extractor.py` + `live_sniffer.py` + `features.py` (strictly avoiding legacy-CSV zero-fill artifact leakage!).
4. **Integrate Real OT/ICS Data & Physical-State Safety Verification:** Download/ingest ICS/CPS captures (`Edge-IIoTset`, `HAI`, or `CIC Modbus/DNP3`), upgrade Stage 2 Classifier (`Early Stopping` + `XGBoost + LightGBM` ensemble), and wire physical residual / actuation-conflict invariants into `backend/safety/formal_verifier.py`.

---

## 2. What Is Already Built & Verified (Baseline State)

### 2.1 Pipeline Architecture (`backend/detection/` & `backend/safety/`)
- **Stage 1 — Schema & Normalization:**
  - [`backend/detection/features.py`](../backend/detection/features.py): `FEATURE_NAMES` (`32` canonical CICFlowMeter features in microseconds) + `FEATURE_ALIASES` (`CICIDS2017`, `CSE-CIC-IDS2018`, `CICDDoS2019`, `CICIoMT2024`).
  - [`backend/detection/normalizer.py`](../backend/detection/normalizer.py): Signed `log1p` on `9` heavy-tailed `VOLUMETRIC_INDICES`, then `RobustScaler`, clipped to `[-50, 50]`.
- **Stage 2 — Known-Attack Classifier:**
  - [`backend/detection/classifier.py`](../backend/detection/classifier.py): `AttackClassifier` (`XGBoost`, GPU CUDA active on `RTX 5050`). Evaluates **every** flow (Pipeline v2 classifier-first invariant).
- **Stage 3 — Statistical Evidence:**
  - [`backend/detection/statistical.py`](../backend/detection/statistical.py): Benign-fitted Z-score (`threshold=7.7135`, calibrated at `p99` on held-out calibration).
- **Stage 4 — Deep Autoencoder (`HybridResAE`):**
  - [`backend/detection/autoencoder.py`](../backend/detection/autoencoder.py): Supports backward-compatible `"mlp"` and new `"hybrid_res_ae"` (`_HybridResAE`: `32 -> 128 -> 64 -> 24` with `_ResBlock`, `LayerNorm`, `SiLU`, denoising corruption `10%` masking + `0.03 * feat_std` jitter, `SmoothL1Loss`, per-feature standardized reconstruction error `0.60` + latent Mahalanobis `0.40`).
- **PCAP & Live Parity Extractors:**
  - [`backend/detection/pcap_extractor.py`](../backend/detection/pcap_extractor.py): Pure-Python streaming `.pcap` / `.pcapng` / `.pcap.gz` parser reusing `LiveFlowSniffer.parse_ipv4_packet` and `FlowRecord` ([`backend/detection/live_sniffer.py`](../backend/detection/live_sniffer.py)) for zero train/serve/PCAP skew.
  - [`scripts/eval_pcap.py`](../scripts/eval_pcap.py): Standalone untouched-PCAP benchmark runner + sidecar fingerprint exporter.
- **Deterministic Routing & Formal Safety Gate:**
  - [`backend/detection/router.py`](../backend/detection/router.py) & [`backend/detection/pipeline.py`](../backend/detection/pipeline.py): Pure routing (`known_attack`, `human_review`, `unknown_anomaly_review`, `benign`).
  - [`backend/safety/formal_verifier.py`](../backend/safety/formal_verifier.py): Embedded `z3-solver` (`I_1` Critical Asset Preservation, `I_2` D3FEND Ontological Conformance, `I_3` Atomic HMAC Rollback Receipt, `I_4` Proportionality Constraint), simulation-by-default.

### 2.2 Exact Verified Numbers (`candidate-unified-2017-2024-v3`)
From `data/models/candidates/candidate-unified-2017-2024-v3/metrics.json` & `independent_pcap_eval.json` (status: `production_approved: false`, `shadow_only_not_promoted`):

- **Split & Deduplication (60/20/20 capture-disjoint forward-in-time + exact/near feature deduplication):**
  - `training`: `5,480,750` dedup rows (`2,571,423` stratified fit: `1,800,000` Benign + `771,423` Attacks)
  - `calibration`: `1,596,432` dedup rows (`1,195,292` Benign + `401,140` Attacks)
  - `final_test`: `1,511,678` dedup rows (`1,143,155` Benign + `368,523` Attacks)
  - `ood_test`: `122,770` dedup rows (`DNS_Spoofing` `50,004`, `MITM-ArpSpoofing` `70,470`, `MQTT-Malformed_Data` `1,263`, `ARP_Spoofing` `1,033`)
- **Held-Out Test (`N = 1,511,678`):**
  - **XGBoost Classifier (8 classes):** Accuracy `0.9669`, Weighted F1 **`0.9665`**, Macro F1 **`0.8505`**, ECE `0.006622`, `conf >= 0.58`.
    - Per-class F1: `Benign 0.9863`, `Bot 0.9731`, `BruteForce 0.9442`, `DDoS 0.9381`, `WebAttack 0.8862`, `DoS 0.8781`, `PortScan 0.8618`, **`Infiltration 0.3362`** (`support = 8,698`).
    - Key confusion pairs: `DDoS -> DoS = 11,645`, `DoS -> Benign = 10,575`, `Infiltration <-> Benign = 5,748 / 5,771`.
  - **Pipeline Binary (Attack vs Benign):** Precision `0.9362`, Recall `0.9485`, **F1 `0.9423`**, Benign FPR `0.020834`.
  - **Stage 4 `HybridResAE` (`500k` train Benign, `150k` cal):** `threshold = 2.3817` (`p99`), `benign_fpr = 0.010036` (`1.00%`), `attack_detection_rate = 0.549187` (**`54.92%`**, up from `38.45%` plain MLP and `28.63%` in `v2`), `attack_to_benign_ratio = 12.64x` (`5.381` vs `0.4256`).
- **Unseen OOD (`122,770` L2/MQTT/DNS spoofing & malformed rows):**
  - `autoencoder_ood_flag_rate = 0.025772` (`2.58%`), `pipeline_actionable_rate = 0.212047` (`21.20%`).
- **Untouched Enterprise PCAPs (`AIT-LDSv2`, `4` PCAPs = `625,552` flows @ `12,630.2 flows/sec`):**
  - `ait_dnsteal_exfil.pcap`: `151,927 / 252,470` AE flagged (`151,877` `unknown_anomaly_review`).
  - `ait_wpdiscuz_webattack.pcap`: `151,773 / 250,122` AE flagged (`151,726` `unknown_anomaly_review`).
  - `ait_webserver_day1.pcap` & `day2.pcap`: `56,727 / 108,808` (`~52.1%`) and `7,359 / 14,152` (`~52.0%`) AE flagged — demonstrating strong unseen-topology drift when evaluated without site-local calibration (`ground_truth_label: null`).
- **Test & Quality Gate (verified at commit `c74f78d`):**
  - `python -m pytest -q`: **`570 passed`**
  - `python verify.py`: **`19/19 passed`**
  - `python -m bandit` on changed detection/training scripts: **`No issues identified`**

---

## 3. Available Hardware, Environment & Local Dataset Inventory

### 3.1 Compute & Python Runtime (Verified on Disk)
- **OS / Shell:** Windows (PowerShell 5.1 — **NOTE:** `&&` fails in PowerShell 5.1; chain commands with `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`!).
- **Disk Space:** `114.12 GB` free on `C:\` (`361.78 GB` used).
- **GPU:** `NVIDIA GeForce RTX 5050 Laptop GPU` (`8151 MiB` VRAM, driver `621.24`).
- **Python:** `C:\Users\wwwsa\AppData\Local\Programs\Python\Python312\python.exe` (`3.12.10`, no `.venv` directory).
- **CRITICAL PACKAGE CATCH:**
  - `xgboost 3.4.1` **CUDA WORKS** (`XGBClassifier(device="cuda")` verified on RTX 5050).
  - **`torch 2.14.1+cpu` IS CPU-ONLY (`torch.cuda.is_available() == False`)!** Stage 4 AE training/retraining ran on CPU because PyTorch CUDA wheels were not installed. Install CUDA-enabled PyTorch (compatible with RTX 5050 / Blackwell `sm_120`, e.g., CUDA `12.8+`) before heavy neural/VAE experiments.
  - **Installed:** `scikit-learn`, `pandas`, `scapy`, `z3-solver` (`z3`), `sympy`, `xgboost`.
  - **NOT Installed yet:** `lightgbm`, `catboost`, `optuna`, `dpkt`, `pymodbus`.

### 3.2 Datasets Already on Disk (`~79 GB` raw + `0.74 GB` caches)

| Directory (relative to repo root) | Contents / Scope | Files | Size | Status in `v3` |
|---|---|---:|---:|---|
| `cyberguard/datasets/cicids2017_real` | CICIDS2017 ISCX CSVs | 8 | `0.82 GB` | Used in `v2` & `v3` (cached in `unified_2017_2018_cache`) |
| `data/datasets/cse-cic-ids2018` | CSE-CIC-IDS2018 CSVs | 18 | `2.91 GB` | Used in `v2` & `v3` (cached in `unified_2017_2018_cache`) |
| `data/datasets/hikari` | HIKARI-2021 & 2022 encrypted flow CSVs | 3 | `0.46 GB` | Used in `v2` & `v3` (cached in `unified_2017_2018_cache`) |
| `data/datasets/external/cicddos2019` | `CSV-03-11.zip`, `CSV-01-12.zip`, metadata | 3 | `4.89 GB` | Cached in `unified_v3_cache` (`18` DDoS CSVs) |
| `data/datasets/external/ciciomt2024` | CICFlowMeter IoMT CSVs (attacks + benign + OOD) | 51 | `15.54 GB` | Cached in `unified_v3_cache` (`49` in-scope + `2` OOD) |
| `data/datasets/external/ciciot2023` | **Raw PCAPs** (30 captures: DDoS/DoS/Mirai/Recon/Web + 3 OOD spoofing) | 30 | `29.56 GB` | Cached in `unified_v3_cache` via `pcap_extractor.py` |
| `data/datasets/external/iot23` | IoT-23 **raw PCAPs** + `conn.log.labeled` | 43 | `15.76 GB` | Cached in `unified_v3_cache` (`14` scenarios) |
| `data/datasets/external/ait_ldsv2` | `russellmitchell.zip` (AIT Log & Packet Dataset v2) | 1 | `6.64 GB` | **Partially untouched** (`4` PCAPs extracted to `independent_pcap_eval/`, **labels NOT yet mapped**) |
| `data/datasets/external/ctu13` | CTU-13 Botnet archive | 1 | `1.86 GB` | **100% Untouched** — ready for independent Botnet/C2 PCAP benchmark |
| `data/datasets/independent_pcap_eval` | Extracted `ait_dnsteal_exfil.pcap` (`421.6 MB`), `ait_wpdiscuz_webattack.pcap` (`309.1 MB`), `ait_webserver_day1.pcap` (`984.2 MB`), `ait_webserver_day2.pcap` (`179.9 MB`) | 4 | `1.85 GB` | Evaluated unlabeled (`ground_truth_label: null`) |
| `data/datasets/unified_2017_2018_cache` | Deduplicated 32-feature `.npz` caches (2017/2018/HIKARI) | 19 | `0.53 GB` | Built |
| `data/datasets/unified_v3_cache` | Deduplicated 32-feature `.npz` caches (2019–2024) | 106 | `0.21 GB` | Built |

**Active scripts to reuse directly (do not reinvent):**
- [`scripts/prepare_external_caches.py`](../scripts/prepare_external_caches.py) — deterministic `.npz` feature cache builder with `row_hashes`, `near_hashes`, chronological timestamps.
- [`scripts/train_unified_v3.py`](../scripts/train_unified_v3.py) — full stratified multi-year pipeline trainer + threshold calibration + artifact manifest signing.
- [`scripts/upgrade_ae_v3.py`](../scripts/upgrade_ae_v3.py) — fast Stage 4-only AE re-training & full `final_test` + `ood_test` re-evaluation (runs in ~4.5 min even on CPU!).
- [`scripts/eval_pcap.py`](../scripts/eval_pcap.py) — evaluates any bundle directly on raw PCAPs.
- [`scripts/recalibrate_autoencoder.py`](../scripts/recalibrate_autoencoder.py) — recalibrates AE thresholds cleanly without breaking artifact contracts.

---

## 4. What to Install & Download Next

> **NETWORK RULE (CRITICAL):** The user's home internet disconnects if saturated. Any downloader script (`curl`, `aria2c`, `aria2`, Python `requests`) **MUST throttle bandwidth to `<= 8 MB/s`** (`--max-rate 8M` / `max_download_bytes_per_sec = 8_000_000`).  
> **DISK BUDGET:** Only `114.12 GB` is free on `C:\`. Keep new downloads modular and delete temporary `.zip`/`.tar` archives after verification if needed.

### 4.1 Python Packages to Install
1. **PyTorch with CUDA (for RTX 5050 `sm_120`):** Check `torch` CUDA 12.8+ wheels on PyTorch index (`https://download.pytorch.org/whl/cu128`) so Stage 4 neural networks / VAEs train in seconds on GPU instead of CPU. Verify `python -c "import torch; print(torch.cuda.is_available(), torch.cuda.get_device_name(0))"` after installing.
2. **Gradient Boosting & Tuning:** `pip install lightgbm optuna` (optional: `catboost`).
3. **ICS/OT Protocol Helpers (optional / or keep parser pure-Python in `pcap_extractor.py`):** `pip install pymodbus` (for offline Modbus test simulation/verification fixtures — verify `pip check` afterward!).

### 4.2 Datasets to Download for Track 3 (OT / ICS / Cyber-Physical Systems)
Current datasets cover IT + IoT + IoMT, **but contain zero real industrial OT/ICS protocols (`Modbus TCP`, `DNP3`, `S7comm`, `OPC-UA`) or physical plant telemetry (`sensors`/`actuators`)**. Prioritize:

1. **First Choice (Lightweight + Rich IIoT/ICS Protocols + PCAPs): `Edge-IIoTset`** (IEEE DataPort / Kaggle mirror)
   - Why: Contains real **Modbus TCP, MQTT, HTTP, DNS, ARP/MITM Spoofing, PortScan, DoS/DDoS, Injection** across IIoT sensors/actuators. Gives labeled L2 + ICS/IIoT traffic directly compatible with `pcap_extractor.py`.
2. **Second Choice (True Physical Cyber-Physical System — PLC + Physical Plant State): `HAI Security Dataset`** (`icssecurity/hai` on GitHub — Hardware-in-the-Loop Augmented ICS)
   - Why: Free on GitHub (unlike SWaT/WADI which require iTrust manual approval), pairs **real physical process variables** (boiler/turbine/water pressures, temperatures, valve commands, setpoints) with cyber attack labels — ideal for building the **Physical Twin Residual + Z3 $I_5$ Physical Safety Invariant** in `formal_verifier.py`.
3. **Third Choice (Native ICS Network PCAPs): `CIC Modbus Dataset 2023` or `CIC DNP3 Intrusion Dataset`** (UNB CIC)
   - Why: Clean native Modbus/DNP3 `.pcap` captures for validating `ics_write_vs_read_ratio`, `ics_func_code_novelty`, and `is_ics_ot_port` directly in `pcap_extractor.py`.
4. **Zero-Download Local Assets to Unlock First:**
   - Extract `CTU-13` (`data/datasets/external/ctu13/`, `1.86 GB`) PCAP + `.binetflow` ground-truth labels.
   - Extract `russellmitchell.zip` (`data/datasets/external/ait_ldsv2/`, `6.64 GB`) `labels/` metadata to evaluate `ait_*.pcap` with true ground-truth F1/FPR.

---

## 5. Exact Roadmap for What You Must Build

### Phase A — Quick Wins on `v3` (0 New Downloads, Highest Immediate ROI)
1. **Upgrade `HybridResAE` inside [`backend/detection/autoencoder.py`](../backend/detection/autoencoder.py):**
   - **Tighter Bottleneck:** Test `hidden_dims=(128, 64, 10)` or `(128, 64, 12)` instead of `(128, 64, 24)`. Currently `24/32 = 75%` capacity lets subtle attacks (`ARP_Spoofing`, `DNS_Spoofing`, `MQTT-Malformed_Data`) reconstruct cleanly.
   - **Multi-Centroid Mahalanobis:** Instead of a single `_z_mean` & `_z_inv_cov` across 8 disparate datasets (enterprise HTTPS vs IoT telemetry), cluster calibration benign embeddings $Z_{\text{cal}}$ with `MiniBatchKMeans(n_clusters=16..32)` and score each flow by **minimum Mahalanobis distance to nearest benign centroid** (with shared/regularized or per-cluster diagonal/full covariance). Serialize cluster centroids cleanly into `.pt` checkpoint while keeping `mlp` and single-center `hybrid_res_ae` checkpoints 100% backward-compatible!
   - **Site-Local Calibration Mode:** Enhance [`scripts/recalibrate_autoencoder.py`](../scripts/recalibrate_autoencoder.py) so deploying on an unseen network (e.g. `ait_webserver_day1.pcap`) recalibrates centroids + empirical `p99` threshold from local benign traffic, driving the `~52%` unseen-topology drift down toward `~1%`.
2. **Unlock Ground-Truth Evaluation on `AIT-LDSv2` & `CTU-13`:**
   - Add label-mapping adapters in `scripts/eval_pcap.py` (or a small helper) to score `CTU-13` and `AIT-LDSv2` (`ait_dnsteal_exfil`, `ait_wpdiscuz_webattack`, `ait_webserver_day1/2`) with real Precision/Recall/F1/FPR.

### Phase B — Track 3: Expand `32` Features -> `46` Features (`v4` PCAP-Native Schema)
Why `46`? Adding `14` high-signal domain features (`32` existing + `8` cross-flow/temporal + `6` CPS/OT/L2) fixes the exact two blind spots in `v3` (`Infiltration F1 = 0.3362` and L2/MQTT OOD `2.58%`) **without** breaking AE density estimation via 100+ noisy columns.

#### Target `46`-Feature Schema (`unified-cps-46features-v4`)
Keep features `0..31` identical to `FEATURE_NAMES` in [`backend/detection/features.py`](../backend/detection/features.py), and append:

| Index | Feature Name | Group | Why It Matters (Target Blind Spot) |
|---:|---|---|---|
| 32 | `transport_proto_code` | Context | Separates TCP / UDP / ICMP / ARP-L2 cleanly |
| 33 | `dst_port_category` | Context | Buckets Well-known / ICS-OT / Ephemeral ports |
| 34 | `src_unique_dst_ports_win` | Temporal (5–10s window) | Immediate signal for `PortScan` & lateral recon |
| 35 | `src_unique_dst_ips_win` | Temporal (5–10s window) | Immediate signal for worms, `Bot` spreading, scanning |
| 36 | `host_pair_flow_rate_win` | Temporal (5–10s window) | Captures bursty/beaconing `(src, dst)` correlation |
| 37 | `zero_payload_pkt_ratio` | Flow Structure | Separates empty ACK/SYN floods/scans from data flows |
| 38 | `pkt_len_cv` | Flow Structure | Packet-length coefficient of variation (`std / mean`); exposes encrypted `Infiltration` & DNS tunneling |
| 39 | `iat_periodicity_score` | Temporal / CPS | PLC/Sensor polling is highly periodic; attacker injection breaks periodicity |
| 40 | `is_ics_ot_port` | CPS / OT | Flags Modbus (`502`), S7comm (`102`), DNP3 (`20000`), OPC-UA (`4840`), BACnet (`47808`), EtherNet/IP (`44818`), MQTT (`1883/8883`) |
| 41 | `l2_mac_ip_changes_win` | CPS / L2 | Tracks MAC-to-IP churn in Ethernet frames — directly detects `ARP_Spoofing` & `MITM-ArpSpoofing` |
| 42 | `ics_write_vs_read_ratio` | CPS / OT | Parses Modbus/OT payload header (e.g., Modbus FC `0x05/0x06/0x0F/0x10` write vs `0x01–0x04` read) |
| 43 | `ics_func_code_novelty` | CPS / OT | Flags unseen OT function code per `(src, dst)` baseline |
| 44 | `physical_residual_score` | CPS / Physical Twin | Normalized residual $\lvert y(t) - \hat{y}(t) \rvert$ between physical sensor state and expected dynamics (0 when uninstrumented) |
| 45 | `actuation_safety_conflict` | CPS / Physical Twin | Binary/continuous conflict indicator when a network write command violates physical plant envelope |

> **CRITICAL ANTI-LEAKAGE ENGINEERING RULE (DO NOT VIOLATE):**
> Pre-extracted 2017–2024 CSVs (`CICIDS2017`, `CSE-CIC-IDS2018`, `CICDDoS2019`, `CICIoMT2024`) **do NOT have Ethernet MAC headers, sliding cross-flow timestamps across the whole LAN, or Modbus payloads**.
> If you train `v4` by mixing legacy CSV rows (with `0` stuffed into features `32..45`) together with PCAP-derived rows (real non-zero `32..45`), XGBoost & Autoencoder will learn a **trivial dataset-fingerprint shortcut** ("all-zero `32..45` = legacy IT benign/attack") and fail in production!
> **Correct Design:**
> - Keep `v3` (`32` features, `unified-2017-2024-32features-v3`) intact for legacy CSV compatibility (`FEATURE_NAMES` vs `FEATURE_NAMES_V4` or schema-versioned bundles).
> - Train **`v4` (`46` features)** exclusively from **raw PCAPs** (`CICIoT2023`, `IoT-23`, `CTU-13`, `AIT-LDSv2` split disjointly, plus newly downloaded `Edge-IIoTset` / `CIC Modbus` / `HAI`) processed identically through [`pcap_extractor.py`](../backend/detection/pcap_extractor.py) and [`live_sniffer.py`](../backend/detection/live_sniffer.py) so **train == PCAP eval == live sniff** with zero skew!

### Phase C — Stage 2 Classifier Upgrade (`classifier.py` & `train_unified_v4.py`)
1. Use the held-out `calibration` split (`validation_data`) for **Early Stopping** (currently unused in `AttackClassifier.fit`).
2. Benchmark **XGBoost (`device="cuda"`) + LightGBM** weighted/stacked ensemble + per-class probability calibration (Temperature Scaling or Isotonic Regression) to slash the two main confusion errors: `DDoS <-> DoS` (`11,645`) and `DoS -> Benign` (`10,575`).
3. Ensure `AttackClassifier.load()` remains backward-compatible with existing single-XGBoost `v3` bundles.

### Phase D — Formal Cyber-Physical Safety Gate (`backend/safety/formal_verifier.py`)
Extend the Z3 invariant suite ($I_1..I_4$) with a domain-specific **Physical Safety Invariant ($I_5$ — Physical Envelope & Interlock Preservation)** informed by features `44–45` (`physical_residual_score`, `actuation_safety_conflict`):
- Prevent automated mitigation (e.g., `isolate_host` / `drop_port`) from severing a safety-critical PLC/controller link during an active physical transient or emergency interlock unless explicit Two-Person approval + safe fallback setpoint holds.
- Pair with [`docs/SURICATA_EVIDENCE_BRIDGE.md`](SURICATA_EVIDENCE_BRIDGE.md) so payload signatures (e.g., DNS exfil / malformed MQTT / unauthorized Modbus writes) fuse cleanly with flow scores in Smart Logs.

---

## 6. Hard Operational Constraints & Verification Checklist

1. **Git Hygiene:** NEVER commit `*.csv`, `*.pcap*`, `*.npz`, `*.zip`, or `data/models/candidates/*` (verified in `.gitignore`). Keep large datasets untracked locally.
2. **Production Safety Gate:** Keep `production_approved: false` on new candidate bundles until independent labeled PCAP evaluation and `docs/INDEPENDENT_EVALUATION.md` shadow checks pass.
3. **Train/Serve/PCAP Parity:** Any new feature added to `features.py` MUST be computed identically in `pcap_extractor.py`, `live_sniffer.py`, and training cache scripts, with unit tests proving parity!
4. **Mandatory Verification Command After Final Edits (PowerShell 5.1 syntax):**
   ```powershell
   python -m compileall -q backend cyberguard scripts tests verify.py; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; python -m pip check; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; python -m pytest -q; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; python verify.py; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; python -m bandit -r backend cyberguard -x "*/tests/*" -f txt
   ```
   All 5 checks must pass with zero failures/skips/security findings before committing or declaring completion.
