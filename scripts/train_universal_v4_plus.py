"""Multi-Plant Universal ICS v4-Plus Trainer & Cross-Plant Evaluator.

Trains `candidate-universal-ics-v4-plus` across 6 real/simulated ICS/IIoT + IT
domains using the exact 46-feature (`FEATURE_NAMES_V4`) schema with ZERO
train->cal->test leakage:
  1. S7-1500 LevelControl (`data/datasets/ics_level_control_v2`)
  2. KIT S7-1512/1516 `s7-attacks` (`data/datasets/kit_s7_v4_cache`)
  3. QUT S7comm 2017 (`data/datasets/external/qut_s7comm`)
  4. Lemay Modbus 2016 (`data/datasets/external/lemay_modbus_2016`)
  5. CIC Modbus Dataset 2023 (`data/datasets/external/cic_modbus_2023`)
  6. Edge-IIoTset PCAPs (`data/datasets/external/edge_iiotset_pcaps`)
  7. IT/IoT (`data/datasets/unified_v4_cache`)

Also evaluates:
  - Per-domain held-out Macro F1, PR-AUC, ROC-AUC, Pipeline F1, Pipeline Recall, FPR
  - Zero-shot Cross-Plant Generalization on NEVER-SEEN captures:
      * 4SICS-GeekLounge-151021 (clean ICS)
      * Real Siemens S7-1200 / S7-1511 PCAPs
      * Held-out CIC Modbus 2023 `ied4c` plant
      * WUSTL-IIoT-2021 (1.19M flows tabular flow-feature benchmark)
  - Feature importance check (verifying `init_win_bytes_bwd` shortcut mitigation)
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.classifier import AttackClassifier
from backend.detection.features import FEATURE_NAMES_V4, FEATURE_SCHEMA_V4
from backend.detection.integrity import (
    PIPELINE_V2_VERSION,
    ROUTING_V2_SCHEMA_VERSION,
    sha256_file,
    validate_artifact_bundle,
    write_artifact_manifest,
)
from backend.detection.normalizer import Normalizer
from backend.detection.pcap_extractor import extract_pcap_flows
from backend.detection.router import route_signals
from backend.detection.statistical import StatisticalFilter

CLASSES_V4 = [
    "Actuator_Tampering",
    "Benign",
    "Bot",
    "BruteForce",
    "DDoS",
    "DoS",
    "Infiltration",
    "PortScan",
    "Query_Rate_Flood",
    "Sensor_Drift",
    "Setpoint_Manipulation",
    "WebAttack",
]

CACHE_DIR = REPO_ROOT / "data" / "datasets" / "ics_extra_v4_cache"
OUT_DIR = REPO_ROOT / "data" / "models" / "candidates" / "candidate-universal-ics-v4-plus"


def _chronological_split(
    X: np.ndarray, y: np.ndarray, tr_frac: float = 0.70, cal_frac: float = 0.15
) -> Tuple[Tuple[np.ndarray, np.ndarray], Tuple[np.ndarray, np.ndarray], Tuple[np.ndarray, np.ndarray]]:
    n = len(X)
    if n == 0:
        empty_x = np.zeros((0, len(FEATURE_NAMES_V4)), dtype=np.float32)
        empty_y = np.array([], dtype=object)
        return (empty_x, empty_y), (empty_x, empty_y), (empty_x, empty_y)
    i1 = max(1, int(n * tr_frac))
    i2 = max(i1 + 1, int(n * (tr_frac + cal_frac))) if n >= 3 else n
    return (X[:i1], y[:i1]), (X[i1:i2], y[i1:i2]), (X[i2:], y[i2:])


def _cap_sample(X: np.ndarray, y: np.ndarray, max_rows: int, seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    if len(X) <= max_rows:
        return X, y
    rng = np.random.default_rng(seed)
    idx = np.sort(rng.choice(len(X), size=max_rows, replace=False))
    return X[idx], y[idx]


def _save_split_npz(
    path: Path,
    tr: Tuple[np.ndarray, np.ndarray],
    cal: Tuple[np.ndarray, np.ndarray],
    te: Tuple[np.ndarray, np.ndarray],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        path,
        X_tr=tr[0].astype(np.float32),
        y_tr=np.asarray(tr[1], dtype=str),
        X_cal=cal[0].astype(np.float32),
        y_cal=np.asarray(cal[1], dtype=str),
        X_te=te[0].astype(np.float32),
        y_te=np.asarray(te[1], dtype=str),
    )


def _load_split_npz(path: Path):
    d = np.load(path, allow_pickle=False)
    return (
        (d["X_tr"].astype(np.float32), d["y_tr"].astype(str)),
        (d["X_cal"].astype(np.float32), d["y_cal"].astype(str)),
        (d["X_te"].astype(np.float32), d["y_te"].astype(str)),
    )


def _safe_extract_pcap(p: Path, **kwargs):
    try:
        return extract_pcap_flows(p, **kwargs)
    except Exception as exc:
        print(f"  [WARN] Skipping {p.name} due to PCAP parse error: {exc}")
        return np.zeros((0, len(FEATURE_NAMES_V4)), dtype=np.float32), np.array([], dtype=np.int64), [], None


def build_edge_iiotset_cache(force: bool = False):
    cache_path = CACHE_DIR / "edge_iiotset_v4.npz"
    if cache_path.exists() and not force:
        return _load_split_npz(cache_path)

    t0 = time.perf_counter()
    root = REPO_ROOT / "data" / "datasets" / "external" / "edge_iiotset_pcaps"
    specs = [
        ("Modbus.pcap", "Benign", 15000),
        ("Water_Level.pcap", "Benign", 15000),
        ("Temperature_and_Humidity.pcap", "Benign", 12000),
        ("Distance.pcap", "Benign", 8000),
        ("DDoS TCP SYN Flood Attacks.pcap", "DDoS", 8000),
        ("DDoS HTTP Flood Attacks.pcap", "DDoS", 8000),
        ("DDoS UDP Flood Attacks.pcap", "DDoS", 8000),
        ("DDoS ICMP Flood Attacks.pcap", "DDoS", 8000),
        ("Port Scanning attack.pcap", "PortScan", 8000),
        ("OS Fingerprinting attack.pcap", "PortScan", 8000),
        ("Vulnerability scanner attack.pcap", "PortScan", 8000),
        ("Password attacks.pcap", "BruteForce", 8000),
        ("SQL injection attack.pcap", "WebAttack", 8000),
        ("XSS attacks.pcap", "WebAttack", 8000),
        ("Uploading attack.pcap", "WebAttack", 8000),
        ("Backdoor_attack.pcap", "Infiltration", 6000),
        ("Ransomware attack.pcap", "Infiltration", 6000),
        ("MITM (ARP spoofing + DNS) Attack.pcap", "Infiltration", 6000),
    ]
    X_tr_l, y_tr_l, X_cal_l, y_cal_l, X_te_l, y_te_l = [], [], [], [], [], []
    for fname, label, cap in specs:
        p = root / fname
        if not p.exists():
            continue
        X, _, _, _ = _safe_extract_pcap(p, max_flows=cap, schema_version="v4", filter_lan_noise=True)
        if len(X) < 10:
            continue
        y = np.full(len(X), label, dtype=object)
        (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(X, y)
        X_tr_l.append(xtr); y_tr_l.append(ytr)
        X_cal_l.append(xca); y_cal_l.append(yca)
        X_te_l.append(xte); y_te_l.append(yte)
        print(f"  [Edge-IIoTset] {fname} ({label}): {len(X)} flows")

    tr = (np.vstack(X_tr_l), np.concatenate(y_tr_l))
    cal = (np.vstack(X_cal_l), np.concatenate(y_cal_l))
    te = (np.vstack(X_te_l), np.concatenate(y_te_l))
    _save_split_npz(cache_path, tr, cal, te)
    print(f"[Edge-IIoTset] Cached in {time.perf_counter()-t0:.1f}s -> tr={len(tr[0])}, cal={len(cal[0])}, te={len(te[0])}")
    return tr, cal, te


def build_qut_s7comm_cache(force: bool = False):
    cache_path = CACHE_DIR / "qut_s7comm_v4.npz"
    if cache_path.exists() and not force:
        return _load_split_npz(cache_path)

    t0 = time.perf_counter()
    root = REPO_ROOT / "data" / "datasets" / "external" / "qut_s7comm"
    specs = [
        (root / "control" / "hmi.pcap", "Benign", 15000),
        (root / "control" / "attacker.pcap", "Benign", 5000),
        (root / "attack" / "attacker.pcap", "Setpoint_Manipulation", 12000),
    ]
    X_tr_l, y_tr_l, X_cal_l, y_cal_l, X_te_l, y_te_l = [], [], [], [], [], []
    for p, label, cap in specs:
        if not p.exists():
            continue
        X, _, _, _ = _safe_extract_pcap(p, max_flows=cap, schema_version="v4", filter_lan_noise=True)
        if len(X) < 10:
            continue
        y = np.full(len(X), label, dtype=object)
        (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(X, y)
        X_tr_l.append(xtr); y_tr_l.append(ytr)
        X_cal_l.append(xca); y_cal_l.append(yca)
        X_te_l.append(xte); y_te_l.append(yte)
        print(f"  [QUT-S7] {p.parent.name}/{p.name} ({label}): {len(X)} flows")

    tr = (np.vstack(X_tr_l), np.concatenate(y_tr_l))
    cal = (np.vstack(X_cal_l), np.concatenate(y_cal_l))
    te = (np.vstack(X_te_l), np.concatenate(y_te_l))
    _save_split_npz(cache_path, tr, cal, te)
    print(f"[QUT-S7] Cached in {time.perf_counter()-t0:.1f}s -> tr={len(tr[0])}, cal={len(cal[0])}, te={len(te[0])}")
    return tr, cal, te


def build_cic_modbus_cache(force: bool = False):
    cache_path = CACHE_DIR / "cic_modbus_2023_v4.npz"
    if cache_path.exists() and not force:
        return _load_split_npz(cache_path)

    t0 = time.perf_counter()
    root = REPO_ROOT / "data" / "datasets" / "external" / "cic_modbus_2023" / "Modbus Dataset"
    X_tr_l, y_tr_l, X_cal_l, y_cal_l, X_te_l, y_te_l = [], [], [], [], [], []

    # 1. Benign Modbus captures from ied1a (train/cal) and ied4c (held-out unseen IED!)
    ied1a_benign = sorted((root / "benign" / "ied1a").rglob("*.pcap*"))[:5]
    for p in ied1a_benign:
        X, _, _, _ = extract_pcap_flows(p, max_flows=3000, schema_version="v4", filter_lan_noise=True)
        if len(X) < 10:
            continue
        y = np.full(len(X), "Benign", dtype=object)
        n_tr = int(len(X) * 0.80)
        X_tr_l.append(X[:n_tr]); y_tr_l.append(y[:n_tr])
        X_cal_l.append(X[n_tr:]); y_cal_l.append(y[n_tr:])
        print(f"  [CIC-Modbus] benign/{p.name}: {len(X)} flows")

    # Held-out benign from ied4c (NEVER seen in train/cal!)
    ied4c_benign = sorted((root / "benign" / "ied4c").rglob("*.pcap*"))[:3]
    for p in ied4c_benign:
        X, _, _, _ = extract_pcap_flows(p, max_flows=3000, schema_version="v4", filter_lan_noise=True)
        if len(X) < 10:
            continue
        X_te_l.append(X)
        y_te_l.append(np.full(len(X), "Benign", dtype=object))
        print(f"  [CIC-Modbus HELDOUT] benign/ied4c/{p.name}: {len(X)} flows")

    # 2. Pure external attacker PCAP (split chronologically across train/cal/test)
    ext_att = sorted((root / "attack" / "external" / "external-attacker").rglob("*.pcap*"))
    for p in ext_att:
        X, _, flows, _ = _safe_extract_pcap(p, max_flows=15000, schema_version="v4", filter_lan_noise=True)
        if len(X) < 10:
            continue
        # High packet-rate flows -> Query_Rate_Flood; normal-rate -> Setpoint_Manipulation
        pkts_s = X[:, 14]  # flow_packets_s
        y = np.where(pkts_s >= 50.0, "Query_Rate_Flood", "Setpoint_Manipulation").astype(object)
        (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(X, y, 0.65, 0.15)
        X_tr_l.append(xtr); y_tr_l.append(ytr)
        X_cal_l.append(xca); y_cal_l.append(yca)
        X_te_l.append(xte); y_te_l.append(yte)
        print(f"  [CIC-Modbus] external-attacker/{p.name}: {len(X)} flows (flood={(y=='Query_Rate_Flood').sum()}, manip={(y=='Setpoint_Manipulation').sum()})")

    # 3. Compromised IED high-rate flood captures (`veth3614724-1.pcap` had 200+ flows in 5ms)
    ied1a_att = sorted((root / "attack" / "compromised-ied" / "ied1a").rglob("*.pcap*"))
    for p in ied1a_att[:2]:
        X, _, _, _ = extract_pcap_flows(p, max_flows=5000, schema_version="v4", filter_lan_noise=True)
        if len(X) < 20:
            continue
        # Only label clear high-rate burst or non-standard bursts as Query_Rate_Flood
        pkts_s = X[:, 14]
        burst_mask = pkts_s >= 100.0
        if burst_mask.sum() >= 20:
            Xb = X[burst_mask]
            yb = np.full(len(Xb), "Query_Rate_Flood", dtype=object)
            (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(Xb, yb, 0.65, 0.15)
            X_tr_l.append(xtr); y_tr_l.append(ytr)
            X_cal_l.append(xca); y_cal_l.append(yca)
            X_te_l.append(xte); y_te_l.append(yte)
            print(f"  [CIC-Modbus] ied1a-burst/{p.name}: {len(Xb)} burst flows")

    tr = (np.vstack(X_tr_l), np.concatenate(y_tr_l))
    cal = (np.vstack(X_cal_l), np.concatenate(y_cal_l))
    te = (np.vstack(X_te_l), np.concatenate(y_te_l))
    _save_split_npz(cache_path, tr, cal, te)
    print(f"[CIC-Modbus] Cached in {time.perf_counter()-t0:.1f}s -> tr={len(tr[0])}, cal={len(cal[0])}, te={len(te[0])}")
    return tr, cal, te


def build_lemay_cache(force: bool = False):
    cache_path = CACHE_DIR / "lemay_modbus_v4.npz"
    if cache_path.exists() and not force:
        return _load_split_npz(cache_path)

    t0 = time.perf_counter()
    root = REPO_ROOT / "data" / "datasets" / "external" / "lemay_modbus_2016"
    # Clean polling baseline + labeled captures
    X_tr_l, y_tr_l, X_cal_l, y_cal_l, X_te_l, y_te_l = [], [], [], [], [], []

    poll_pcap = root / "Modbus_polling_only_6RTU(2).pcap"
    if poll_pcap.exists():
        X, _, _, _ = extract_pcap_flows(poll_pcap, max_flows=6000, schema_version="v4", filter_lan_noise=True)
        y = np.full(len(X), "Benign", dtype=object)
        (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(X, y, 0.60, 0.15)
        X_tr_l.append(xtr); y_tr_l.append(ytr)
        X_cal_l.append(xca); y_cal_l.append(yca)
        X_te_l.append(xte); y_te_l.append(yte)

    # Characterization + CnC + Exploit PCAPs (split chronologically 55/15/30)
    specs = [
        ("characterization_modbus_6RTU_with_operate.pcap", "Setpoint_Manipulation", 4000),
        ("send_a_fake_command_modbus_6RTU_with_operate.pcap", "Setpoint_Manipulation", 4000),
        ("CnC_uploading_exe_modbus_6RTU_with_operate.pcap", "Infiltration", 3000),
        ("exploit_ms08_netapi_modbus_6RTU_with_operate.pcap", "Infiltration", 3000),
        ("moving_two_files_modbus_6RTU.pcap", "Infiltration", 3000),
    ]
    wr_idx = FEATURE_NAMES_V4.index("ics_write_vs_read_ratio")
    for fname, att_lbl, cap in specs:
        p = root / fname
        if not p.exists():
            continue
        X, _, flows, _ = _safe_extract_pcap(p, max_flows=cap, schema_version="v4", filter_lan_noise=True)
        if len(X) < 10:
            continue
        if att_lbl == "Infiltration":
            y = np.array([att_lbl if (f.get("dst_port") != 502 and f.get("src_port") != 502) else "Benign" for f in flows], dtype=object)
        else:
            y = np.array([att_lbl if X[i, wr_idx] > 0 else "Benign" for i in range(len(X))], dtype=object)
        (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(X, y, 0.55, 0.15)
        X_tr_l.append(xtr); y_tr_l.append(ytr)
        X_cal_l.append(xca); y_cal_l.append(yca)
        X_te_l.append(xte); y_te_l.append(yte)
        print(f"  [Lemay] {fname}: {len(X)} flows (att={(y!='Benign').sum()})")

    tr = (np.vstack(X_tr_l), np.concatenate(y_tr_l))
    cal = (np.vstack(X_cal_l), np.concatenate(y_cal_l))
    te = (np.vstack(X_te_l), np.concatenate(y_te_l))
    _save_split_npz(cache_path, tr, cal, te)
    print(f"[Lemay] Cached in {time.perf_counter()-t0:.1f}s -> tr={len(tr[0])}, cal={len(cal[0])}, te={len(te[0])}")
    return tr, cal, te


def load_it_iot_disjoint(max_per_file: int = 6000):
    cache_dir = REPO_ROOT / "data" / "datasets" / "unified_v4_cache"
    X_tr_l, y_tr_l, X_cal_l, y_cal_l, X_te_l, y_te_l = [], [], [], [], [], []
    label_map = {
        "Benign": "Benign",
        "BenignTraffic": "Benign",
        "DDoS": "DDoS",
        "DoS": "DoS",
        "Bot": "Bot",
        "Mirai": "Bot",
        "PortScan": "PortScan",
        "Recon": "PortScan",
        "VulnerabilityScan": "PortScan",
        "Infiltration": "Infiltration",
        "DNS_Spoofing": "Infiltration",
        "MITM": "Infiltration",
    }
    for p in sorted(cache_dir.glob("*.npz")):
        if p.name.startswith("ood_"):
            continue
        d = np.load(p, allow_pickle=False)
        X = d["X"].astype(np.float32)
        y_raw = d["y"].astype(str)
        if len(X) > max_per_file:
            X = X[:max_per_file]
            y_raw = y_raw[:max_per_file]
        y = np.array([label_map.get(lbl, lbl if lbl in CLASSES_V4 else "Infiltration") for lbl in y_raw], dtype=object)
        (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(X, y, 0.70, 0.15)
        X_tr_l.append(xtr); y_tr_l.append(ytr)
        X_cal_l.append(xca); y_cal_l.append(yca)
        X_te_l.append(xte); y_te_l.append(yte)
    return (
        (np.vstack(X_tr_l), np.concatenate(y_tr_l)),
        (np.vstack(X_cal_l), np.concatenate(y_cal_l)),
        (np.vstack(X_te_l), np.concatenate(y_te_l)),
    )


def evaluate_domain(
    name: str,
    X_raw: np.ndarray,
    y_true: np.ndarray,
    normalizer: Normalizer,
    clf: AttackClassifier,
    stat: StatisticalFilter,
    ae: AutoencoderDetector,
) -> Dict:
    if len(X_raw) == 0:
        return {"domain": name, "n": 0}
    Xn = normalizer.transform(X_raw)
    preds, confs = clf.predict_batch(Xn)
    stat_flags = stat.filter_batch(Xn)
    stat_scores = stat.max_z_scores(Xn)
    ae_scores = ae.score_batch(Xn)
    ae_flags = ae_scores > float(ae.threshold)
    decisions = route_signals(
        preds,
        confs,
        classifier_threshold=clf.confidence_threshold,
        supported_labels=CLASSES_V4,
        statistical_flags=stat_flags,
        statistical_scores=stat_scores,
        autoencoder_available=np.ones(len(preds), dtype=bool),
        autoencoder_flags=ae_flags,
        autoencoder_scores=ae_scores,
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
    )

    y_bin = (y_true != "Benign").astype(int)
    p_non_benign = np.array([1.0 - float(c) if p == "Benign" else float(c) for p, c in zip(preds, confs)])
    pipe_pred = decisions.actionable.astype(int)

    present = sorted(set(y_true.tolist()) | set(preds.tolist()))
    macro_f1 = float(f1_score(y_true, preds, labels=sorted(set(y_true.tolist())), average="macro", zero_division=0))
    benign_mask = y_bin == 0
    att_mask = y_bin == 1
    fpr = float((pipe_pred[benign_mask] == 1).mean()) if benign_mask.any() else 0.0
    p_recall = float(recall_score(y_bin, pipe_pred, zero_division=0)) if att_mask.any() else 0.0
    p_prec = float(precision_score(y_bin, pipe_pred, zero_division=0)) if att_mask.any() else 0.0
    p_f1 = float(f1_score(y_bin, pipe_pred, zero_division=0)) if att_mask.any() else 0.0
    roc = float(roc_auc_score(y_bin, p_non_benign)) if (att_mask.any() and benign_mask.any()) else None
    pr = float(average_precision_score(y_bin, p_non_benign)) if (att_mask.any() and benign_mask.any()) else None

    return {
        "domain": name,
        "n": int(len(X_raw)),
        "n_benign": int(benign_mask.sum()),
        "n_attack": int(att_mask.sum()),
        "macro_f1": round(macro_f1, 4),
        "pipeline_f1": round(p_f1, 4),
        "pipeline_recall": round(p_recall, 4),
        "pipeline_precision": round(p_prec, 4),
        "pipeline_fpr": round(fpr, 4),
        "roc_auc": round(roc, 4) if roc is not None else None,
        "pr_auc": round(pr, 4) if pr is not None else None,
    }


def evaluate_wustl_iiot_2021(
    normalizer: Normalizer,
    clf: AttackClassifier,
    stat: StatisticalFilter,
    ae: AutoencoderDetector,
    max_rows: int = 120000,
) -> Dict:
    csv_path = REPO_ROOT / "data" / "datasets" / "external" / "wustl_iiot_2021" / "wustl_iiot_2021.csv"
    if not csv_path.exists():
        return {"domain": "wustl_iiot_2021", "n": 0}
    df = pd.read_csv(csv_path)
    # Stratified sample to preserve all rare classes (CommInj 259, Backdoor 212) + normal + DoS + Reconn
    if len(df) > max_rows:
        att = df[df["Traffic"] != "normal"]
        norm = df[df["Traffic"] == "normal"].sample(n=max_rows - len(att), random_state=42)
        df = pd.concat([norm, att], ignore_index=True)

    X = np.zeros((len(df), len(FEATURE_NAMES_V4)), dtype=np.float32)
    dur = np.maximum(df["Dur"].to_numpy(dtype=np.float32), 1e-6)
    sp = df["SrcPkts"].to_numpy(dtype=np.float32)
    dp = df["DstPkts"].to_numpy(dtype=np.float32)
    sb = df["SrcBytes"].to_numpy(dtype=np.float32)
    db = df["DstBytes"].to_numpy(dtype=np.float32)
    tot_p = np.maximum(df["TotPkts"].to_numpy(dtype=np.float32), 1.0)
    tot_b = df["TotBytes"].to_numpy(dtype=np.float32)

    X[:, 0] = df["Dport"].to_numpy(dtype=np.float32)
    X[:, 1] = df["Proto"].to_numpy(dtype=np.float32)
    X[:, 2] = dur * 1e6
    X[:, 3] = sp
    X[:, 4] = dp
    X[:, 5] = sb
    X[:, 6] = db
    X[:, 7] = np.where(sp > 0, sb / np.maximum(sp, 1.0), 0.0)
    X[:, 11] = np.where(dp > 0, db / np.maximum(dp, 1.0), 0.0)
    X[:, 13] = tot_b / dur
    X[:, 14] = tot_p / dur
    X[:, 15] = (dur * 1e6) / tot_p
    X[:, 18] = df["SIntPkt"].to_numpy(dtype=np.float32) * 1e3
    X[:, 21] = df["DIntPkt"].to_numpy(dtype=np.float32) * 1e3
    X[:, 32] = df["Proto"].to_numpy(dtype=np.float32)  # transport_proto_code
    X[:, 40] = np.where(df["Dport"].to_numpy() == 502, 1.0, 0.0)  # is_ics_ot_port

    tmap = {
        "normal": "Benign",
        "DoS": "DoS",
        "Reconn": "PortScan",
        "CommInj": "Setpoint_Manipulation",
        "Backdoor": "Infiltration",
    }
    y = df["Traffic"].map(lambda t: tmap.get(str(t), "Infiltration")).to_numpy(dtype=object)
    res = evaluate_domain("WUSTL-IIoT-2021 (Unseen Tabular Mapped)", X, y, normalizer, clf, stat, ae)
    return res


def main():
    t_start = time.perf_counter()
    print("=== Building / Loading Multi-Plant 46-Feature Caches ===")
    # 1. S7-1500 LevelControl
    s7_dir = REPO_ROOT / "data" / "datasets" / "ics_level_control_v2" / "caches"
    d_s7_tr = np.load(s7_dir / "ics_train_v4.npz", allow_pickle=False)
    d_s7_cal = np.load(s7_dir / "ics_cal_v4.npz", allow_pickle=False)
    d_s7_te = np.load(s7_dir / "ics_heldout_v4.npz", allow_pickle=False)
    X_s7_tr, y_s7_tr = d_s7_tr["X"].astype(np.float32), d_s7_tr["y"].astype(object)
    X_s7_cal, y_s7_cal = d_s7_cal["X"].astype(np.float32), d_s7_cal["y"].astype(object)
    X_s7_te, y_s7_te = d_s7_te["X"].astype(np.float32), d_s7_te["y"].astype(object)
    print(f"[S7-1500] tr={len(X_s7_tr)}, cal={len(X_s7_cal)}, te={len(X_s7_te)}")

    # 2. KIT S7-1512/1516
    kit_dir = REPO_ROOT / "data" / "datasets" / "kit_s7_v4_cache"
    d_kit_tr = np.load(kit_dir / "kit_train_v4.npz", allow_pickle=False)
    d_kit_cal = np.load(kit_dir / "kit_cal_v4.npz", allow_pickle=False)
    d_kit_te = np.load(kit_dir / "kit_heldout_v4.npz", allow_pickle=False)
    X_kit_tr, y_kit_tr = d_kit_tr["X"].astype(np.float32), np.where(d_kit_tr["y"].astype(str) == "S7_Data_Modification", "Setpoint_Manipulation", d_kit_tr["y"].astype(str)).astype(object)
    X_kit_cal, y_kit_cal = d_kit_cal["X"].astype(np.float32), np.where(d_kit_cal["y"].astype(str) == "S7_Data_Modification", "Setpoint_Manipulation", d_kit_cal["y"].astype(str)).astype(object)
    X_kit_te, y_kit_te = d_kit_te["X"].astype(np.float32), np.where(d_kit_te["y"].astype(str) == "S7_Data_Modification", "Setpoint_Manipulation", d_kit_te["y"].astype(str)).astype(object)
    print(f"[KIT-S7] tr={len(X_kit_tr)}, cal={len(X_kit_cal)}, te={len(X_kit_te)}")

    # 3. Edge-IIoTset, QUT, CIC Modbus 2023, Lemay, IT/IoT
    (X_edge_tr, y_edge_tr), (X_edge_cal, y_edge_cal), (X_edge_te, y_edge_te) = build_edge_iiotset_cache()
    (X_qut_tr, y_qut_tr), (X_qut_cal, y_qut_cal), (X_qut_te, y_qut_te) = build_qut_s7comm_cache()
    (X_cic_tr, y_cic_tr), (X_cic_cal, y_cic_cal), (X_cic_te, y_cic_te) = build_cic_modbus_cache()
    (X_lem_tr, y_lem_tr), (X_lem_cal, y_lem_cal), (X_lem_te, y_lem_te) = build_lemay_cache()
    (X_it_tr, y_it_tr), (X_it_cal, y_it_cal), (X_it_te, y_it_te) = load_it_iot_disjoint()
    print(f"[IT/IoT] tr={len(X_it_tr)}, cal={len(X_it_cal)}, te={len(X_it_te)}")

    # Cap large domains so no single OS/plant dominates the trees
    X_kit_tr_b, y_kit_tr_b = _cap_sample(X_kit_tr, y_kit_tr, 25000, seed=1)
    X_edge_tr_b, y_edge_tr_b = _cap_sample(X_edge_tr, y_edge_tr, 35000, seed=2)
    X_it_tr_b, y_it_tr_b = _cap_sample(X_it_tr, y_it_tr, 120000, seed=3)
    # Upweight rare S7-1500 & QUT/Lemay ICS classes so 120k IT/IoT does not drown out PLC attacks
    X_tr = np.vstack([X_s7_tr, X_s7_tr, X_s7_tr, X_kit_tr_b, X_qut_tr, X_qut_tr, X_cic_tr, X_lem_tr, X_lem_tr, X_edge_tr_b, X_it_tr_b])
    y_tr = np.concatenate([y_s7_tr, y_s7_tr, y_s7_tr, y_kit_tr_b, y_qut_tr, y_qut_tr, y_cic_tr, y_lem_tr, y_lem_tr, y_edge_tr_b, y_it_tr_b])

    X_cal = np.vstack([
        X_s7_cal,
        _cap_sample(X_kit_cal, y_kit_cal, 4000, seed=11)[0],
        X_qut_cal,
        X_cic_cal,
        X_lem_cal,
        _cap_sample(X_edge_cal, y_edge_cal, 5000, seed=12)[0],
        _cap_sample(X_it_cal, y_it_cal, 5000, seed=13)[0],
    ])
    y_cal = np.concatenate([
        y_s7_cal,
        _cap_sample(X_kit_cal, y_kit_cal, 4000, seed=11)[1],
        y_qut_cal,
        y_cic_cal,
        y_lem_cal,
        _cap_sample(X_edge_cal, y_edge_cal, 5000, seed=12)[1],
        _cap_sample(X_it_cal, y_it_cal, 5000, seed=13)[1],
    ])

    print(f"\n=== Training candidate-universal-ics-v4-plus (tr={len(X_tr)}, cal={len(X_cal)}, 0% leakage) ===")
    norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4)
    X_tr_n = norm.fit_transform(X_tr)
    X_cal_n = norm.transform(X_cal)

    stat = StatisticalFilter(threshold=6.0)
    stat.fit(X_tr_n[y_tr == "Benign"])

    clf = AttackClassifier(confidence_threshold=0.60)
    clf.fit(
        X_tr_n,
        y_tr,
        n_estimators=450,
        max_depth=7,
        max_class_weight=20.0,
        weight_power=0.65,
        validation_data=(X_cal_n, y_cal),
        early_stopping_rounds=25,
        use_lightgbm=True,
        lgb_weight=0.35,
        calibrate_temperature=True,
    )

    ae = AutoencoderDetector(
        n_features=len(FEATURE_NAMES_V4),
        k=3.0,
        quantile=99.0,
        hidden_dims=(64, 32, 8),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=8,
    )
    ae.fit(X_tr_n[y_tr == "Benign"], X_cal_n[y_cal == "Benign"], epochs=40, batch=256, lr=2e-3)

    # Top feature importances check
    importances = clf.model.feature_importances_
    top_idx = np.argsort(importances)[::-1][:10]
    top_feats = [(FEATURE_NAMES_V4[i], round(float(importances[i]), 4)) for i in top_idx]
    win_bwd_idx = FEATURE_NAMES_V4.index("init_win_bytes_bwd")
    win_bwd_share = round(float(importances[win_bwd_idx]), 4)
    print("\nTop 10 Features:", top_feats)
    print(f"init_win_bytes_bwd importance share: {win_bwd_share:.4f}")

    # Save bundle
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    norm.save(OUT_DIR / "normalizer.pkl")
    stat.save(OUT_DIR / "statistical.pkl")
    clf.save(OUT_DIR / "classifier.pkl")
    ae.save(OUT_DIR / "autoencoder.pt")

    # Held-out & Zero-Shot Cross-Plant Evaluations
    print("\n=== Evaluating Held-Out & Zero-Shot Unseen Plants ===")
    results = []
    for dom_name, Xt, yt in [
        ("S7-1500 LevelControl (Held-Out)", X_s7_te, y_s7_te),
        ("KIT S7-1512/1516 (Held-Out)", X_kit_te, y_kit_te),
        ("QUT S7comm 2017 (Held-Out)", X_qut_te, y_qut_te),
        ("Lemay Modbus 2016 (Held-Out)", X_lem_te, y_lem_te),
        ("CIC Modbus 2023 ied4c+ext (Held-Out)", X_cic_te, y_cic_te),
        ("Edge-IIoTset (Held-Out)", X_edge_te, y_edge_te),
        ("IT/IoT unified_v4 (Held-Out)", X_it_te, y_it_te),
    ]:
        r = evaluate_domain(dom_name, Xt, yt, norm, clf, stat, ae)
        results.append(r)
        print(f"  {r}")

    # Zero-shot NEVER-SEEN clean ICS captures
    p_4sics_list = list((REPO_ROOT / "data" / "datasets" / "external" / "ics_s7_dnp3_pcap").rglob("4SICS-GeekLounge-151021.pcap"))
    if p_4sics_list:
        X_4s, _, _, _ = _safe_extract_pcap(p_4sics_list[0], max_flows=5000, schema_version="v4", filter_lan_noise=True)
        if len(X_4s):
            r_4s = evaluate_domain("4SICS-GeekLounge-151021 (Zero-Shot Unseen)", X_4s, np.full(len(X_4s), "Benign", dtype=object), norm, clf, stat, ae)
            results.append(r_4s)
            print(f"  {r_4s}")

    # Real Siemens S7-1200 / S7-1511 PCAPs (Zero-Shot Unseen)
    s7_real_l = []
    for p in sorted((REPO_ROOT / "data" / "datasets" / "external" / "ics_s7_dnp3_pcap").rglob("*S7*")):
        if p.suffix.lower() in (".pcap", ".pcapng"):
            Xr, _, _, _ = _safe_extract_pcap(p, max_flows=500, schema_version="v4")
            if len(Xr):
                s7_real_l.append(Xr)
    if s7_real_l:
        X_s7r = np.vstack(s7_real_l)
        r_s7r = evaluate_domain("Siemens S7-1200/1511 PCAPs (Zero-Shot Unseen)", X_s7r, np.full(len(X_s7r), "Benign", dtype=object), norm, clf, stat, ae)
        results.append(r_s7r)
        print(f"  {r_s7r}")

    # WUSTL-IIoT-2021 (1.19M tabular flow benchmark)
    r_wustl = evaluate_wustl_iiot_2021(norm, clf, stat, ae)
    results.append(r_wustl)
    print(f"  {r_wustl}")

    report = {
        "model": "candidate-universal-ics-v4-plus",
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
        "train_rows": int(len(X_tr)),
        "cal_rows": int(len(X_cal)),
        "init_win_bytes_bwd_importance": win_bwd_share,
        "top_10_features": top_feats,
        "evaluations": results,
    }
    (OUT_DIR / "universal_v4_plus_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    ds_hashes = {
        "ics_level_control_v2": sha256_file(s7_dir / "ics_cal_v4.npz"),
        "kit_s7_attacks": sha256_file(kit_dir / "kit_cal_v4.npz"),
        "qut_s7comm_2017": sha256_file(CACHE_DIR / "qut_s7comm_v4.npz"),
        "lemay_modbus_2016": sha256_file(CACHE_DIR / "lemay_modbus_v4.npz"),
        "cic_modbus_2023": sha256_file(CACHE_DIR / "cic_modbus_2023_v4.npz"),
        "edge_iiotset_pcaps": sha256_file(CACHE_DIR / "edge_iiotset_v4.npz"),
    }
    write_artifact_manifest(
        OUT_DIR,
        dataset_entries=[
            {"id": k, "sha256": v} for k, v in ds_hashes.items()
        ],
        metrics={"evaluations": results, "init_win_bytes_bwd_importance": win_bwd_share},
        classes=CLASSES_V4,
        abstention_threshold=0.60,
        code_revision=subprocess.check_output(["git", "rev-parse", "--short=16", "HEAD"], text=True).strip(),
        production_approved=False,
        autoencoder_metadata={
            "architecture": "hybrid_res_ae",
            "hidden_dims": [64, 32, 8],
            "k": 3.0,
            "n_latent_clusters": 8,
            "quantile": 99.0,
            "threshold": float(ae.threshold),
            "threshold_status": "calibrated_disjoint_validation_p99",
        },
        candidate_status="shadow_only_not_promoted",
        coverage_contract={
            "schema_version": "cyberguard-coverage-contract-v1",
            "telemetry_profile": "universal-ics-it-iot-v4-plus",
            "trained_supported_labels": CLASSES_V4,
            "evaluated_labels": CLASSES_V4,
            "ood_only_labels": [],
            "unsupported_labels": [],
        },
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        routing_calibration={
            "known_attack_confidence_threshold": 0.60,
            "statistical_anomaly_threshold": float(stat.threshold),
            "autoencoder_error_threshold": float(ae.threshold),
            "calibration_source": "disjoint_multi_plant_cal_split",
            "calibration_dataset_hashes": ds_hashes,
        },
        evaluation_only=True,
        feature_schema_version=FEATURE_SCHEMA_V4,
    )
    valid = validate_artifact_bundle(OUT_DIR)
    print(f"\nBundle validation: {valid}")
    print(f"Done in {time.perf_counter() - t_start:.1f}s")


if __name__ == "__main__":
    main()
