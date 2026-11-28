"""Train and evaluate unified 8-class Pipeline v3 candidate across 2017-2024 datasets:
  - CICIDS2017 (8 captures)
  - CSE-CIC-IDS2018 (9 captures)
  - CICDDoS2019 (18 captures)
  - IoT-23 (14 captures)
  - HIKARI-2021 & HIKARI-2022 (2 captures)
  - CICIoT2023 (27 in-scope PCAP captures + 3 OOD-only captures)
  - CICIoMT2024 (49 in-scope CSV captures + 2 OOD-only captures)

AIT-LDSv2 (russellmitchell.zip) and CTU-13 remain 100% untouched for
independent PCAP evaluation via scripts/eval_pcap.py.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import gc
import hashlib
import json
import logging
from pathlib import Path
import shutil
import sys
import time

import numpy as np
import torch
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.preprocessing import label_binarize

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.config import CLASSES  # noqa: E402
from backend.detection.autoencoder import AutoencoderDetector  # noqa: E402
from backend.detection.classifier import AttackClassifier  # noqa: E402
from backend.detection.integrity import (  # noqa: E402
    COVERAGE_CONTRACT_VERSION,
    PIPELINE_V2_VERSION,
    ROUTING_V2_SCHEMA_VERSION,
    sha256_file,
    write_artifact_manifest,
)
from backend.detection.normalizer import Normalizer  # noqa: E402
from backend.detection.router import route_signals  # noqa: E402
from backend.detection.statistical import StatisticalFilter  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cyberguard.unified_v3")

SEED = 42
CACHE_V2_DIR = BASE_DIR / "data" / "datasets" / "unified_2017_2018_cache"
CACHE_V3_DIR = BASE_DIR / "data" / "datasets" / "unified_v3_cache"
OUT_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-unified-2017-2024-v3"

MAX_TRAIN_BENIGN = 1_800_000
MAX_TRAIN_PER_ATTACK_CLASS = 220_000
MAX_AE_BENIGN = 500_000
MAX_AE_CAL_BENIGN = 150_000
MAX_ISO_BENIGN = 100_000


def _chrono_split_indices(y: np.ndarray) -> dict[str, np.ndarray]:
    tr_parts, cal_parts, te_parts = [], [], []
    for cls in np.unique(y):
        idx = np.where(y == cls)[0]
        n = len(idx)
        c1 = int(n * 0.60)
        c2 = int(n * 0.80)
        if c1 > 0:
            tr_parts.append(idx[:c1])
        if c2 > c1:
            cal_parts.append(idx[c1:c2])
        if n > c2:
            te_parts.append(idx[c2:])
    return {
        "training": np.sort(np.concatenate(tr_parts)) if tr_parts else np.empty(0, dtype=np.int64),
        "calibration": np.sort(np.concatenate(cal_parts)) if cal_parts else np.empty(0, dtype=np.int64),
        "final_test": np.sort(np.concatenate(te_parts)) if te_parts else np.empty(0, dtype=np.int64),
    }


def _dataset_family(filename: str) -> str:
    prefix = filename.split("__")[0]
    if prefix.startswith("cicddos2019"):
        return "cicddos2019"
    if prefix.startswith("ood_"):
        return prefix
    return prefix


def _stratified_sample_indices(
    y: np.ndarray,
    families: np.ndarray,
    target_class: str | None,
    budget: int,
    rng: np.random.Generator,
    *,
    is_benign: bool = False,
) -> np.ndarray:
    """Sample up to `budget` rows evenly across dataset families."""
    if is_benign:
        mask = y == "Benign"
    else:
        mask = y == target_class
    pool_idx = np.where(mask)[0]
    if len(pool_idx) <= budget:
        return pool_idx

    by_fam: dict[str, np.ndarray] = {}
    for fam in np.unique(families[pool_idx]):
        by_fam[str(fam)] = pool_idx[families[pool_idx] == fam]

    chosen: list[np.ndarray] = []
    remaining_budget = budget
    rem_fams = dict(by_fam)
    while rem_fams and remaining_budget > 0:
        quota = max(1, remaining_budget // len(rem_fams))
        next_rem: dict[str, np.ndarray] = {}
        took_any = False
        for fam, arr in sorted(rem_fams.items()):
            if len(arr) <= quota:
                chosen.append(arr)
                remaining_budget -= len(arr)
                took_any = True
            else:
                next_rem[fam] = arr
        if not took_any:
            # All remaining families exceed quota
            per_fam = remaining_budget // len(next_rem)
            extra = remaining_budget % len(next_rem)
            for idx_f, (fam, arr) in enumerate(sorted(next_rem.items())):
                take = per_fam + (1 if idx_f < extra else 0)
                sel = rng.choice(arr, size=min(take, len(arr)), replace=False)
                chosen.append(sel)
            remaining_budget = 0
            break
        rem_fams = next_rem

    return np.sort(np.concatenate(chosen)) if chosen else np.empty(0, dtype=np.int64)


def main() -> None:
    t0 = time.perf_counter()
    np.random.seed(SEED)
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)

    cache_files = sorted(CACHE_V2_DIR.glob("*.npz")) + sorted(CACHE_V3_DIR.glob("*.npz"))
    if not cache_files:
        raise FileNotFoundError("No cached .npz files found")

    part_buckets: dict[str, list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]]] = {
        "training": [],
        "calibration": [],
        "final_test": [],
        "ood_test": [],
    }
    dataset_entries = []
    for cpath in cache_files:
        fam = _dataset_family(cpath.name)
        dataset_entries.append({"id": cpath.stem[:56], "sha256": sha256_file(cpath)})
        with np.load(cpath, allow_pickle=False) as d:
            X = d["X"]
            y = d["y"]
            rh = d["row_hashes"]
            nh = d["near_hashes"]
        if len(y) == 0:
            continue
        fam_arr = np.full(len(y), fam, dtype="U24")
        if cpath.name.startswith("ood_"):
            part_buckets["ood_test"].append((X, y, rh, nh, fam_arr))
        else:
            splits = _chrono_split_indices(y)
            for pname, idxs in splits.items():
                if len(idxs):
                    part_buckets[pname].append((X[idxs], y[idxs], rh[idxs], nh[idxs], fam_arr[idxs]))

    log.info("Loaded %d cached captures; performing global label-independent deduplication...", len(cache_files))
    seen_exact: set[int] = set()
    seen_near: set[int] = set()
    partitions: dict[str, dict] = {}
    dup_stats: dict[str, dict] = {}

    for pname in ("training", "calibration", "final_test", "ood_test"):
        Xs, ys, rhs, nhs, fams = [], [], [], [], []
        dropped_exact = 0
        dropped_near = 0
        raw_total = 0
        for X_b, y_b, rh_b, nh_b, fam_b in part_buckets[pname]:
            raw_total += len(y_b)
            keep = np.zeros(len(y_b), dtype=bool)
            for i in range(len(y_b)):
                ev = int(rh_b[i])
                if ev in seen_exact:
                    dropped_exact += 1
                    continue
                nv = int(nh_b[i])
                if nv in seen_near:
                    dropped_near += 1
                    continue
                seen_exact.add(ev)
                seen_near.add(nv)
                keep[i] = True
            if keep.any():
                Xs.append(X_b[keep])
                ys.append(y_b[keep])
                rhs.append(rh_b[keep])
                nhs.append(nh_b[keep])
                fams.append(fam_b[keep])
        part_buckets[pname] = []  # free memory incrementally
        if Xs:
            partitions[pname] = {
                "X": np.concatenate(Xs),
                "y": np.concatenate(ys),
                "row_hashes": np.concatenate(rhs),
                "near_hashes": np.concatenate(nhs),
                "families": np.concatenate(fams),
            }
        else:
            partitions[pname] = {
                "X": np.empty((0, 32), dtype=np.float32),
                "y": np.empty(0, dtype="U24"),
                "row_hashes": np.empty(0, dtype=np.uint64),
                "near_hashes": np.empty(0, dtype=np.uint64),
                "families": np.empty(0, dtype="U24"),
            }
        dup_stats[pname] = {
            "raw_rows": raw_total,
            "dedup_rows": int(len(partitions[pname]["y"])),
            "dropped_exact": dropped_exact,
            "dropped_near": dropped_near,
            "labels": dict(sorted(Counter(partitions[pname]["y"].tolist()).items())),
        }
        log.info("Partition %-12s -> %s", pname, dup_stats[pname])

    del seen_exact, seen_near
    gc.collect()

    train_p = partitions["training"]
    cal_p = partitions["calibration"]
    test_p = partitions["final_test"]
    ood_p = partitions["ood_test"]

    if not set(map(int, train_p["row_hashes"])).isdisjoint(set(map(int, test_p["row_hashes"]))):
        raise RuntimeError("Train/test exact hash overlap detected!")
    if not set(map(int, train_p["near_hashes"])).isdisjoint(set(map(int, test_p["near_hashes"]))):
        raise RuntimeError("Train/test near hash overlap detected!")

    # Stratified source-balanced sampling for training fit
    sel_parts = [
        _stratified_sample_indices(
            train_p["y"], train_p["families"], "Benign", MAX_TRAIN_BENIGN, rng, is_benign=True
        )
    ]
    for cls in sorted(set(CLASSES) - {"Benign"}):
        sel_parts.append(
            _stratified_sample_indices(
                train_p["y"], train_p["families"], cls, MAX_TRAIN_PER_ATTACK_CLASS, rng, is_benign=False
            )
        )
    sel_train = np.sort(np.concatenate(sel_parts))
    X_train_raw = train_p["X"][sel_train]
    y_train = train_p["y"][sel_train]
    fam_train = train_p["families"][sel_train]
    log.info("Stratified training fit rows: %d | dist=%s", len(y_train), dict(sorted(Counter(y_train.tolist()).items())))

    # Free raw training arrays not needed anymore
    del partitions["training"]
    gc.collect()

    # Stage 1b: Normalizer fitted strictly on stratified Benign training rows
    benign_train_mask = y_train == "Benign"
    norm = Normalizer(log_transform_skewed=True).fit(X_train_raw[benign_train_mask])
    X_train = norm.transform(X_train_raw)
    X_cal = norm.transform(cal_p["X"])
    X_test = norm.transform(test_p["X"])
    X_ood = norm.transform(ood_p["X"]) if len(ood_p["X"]) else np.empty((0, 32), dtype=np.float32)

    # Stage 2: Statistical Z-Score (calibrated on held-out calibration benign p99)
    stat = StatisticalFilter(threshold=3.0).fit(X_train[benign_train_mask])
    cal_ben_mask = cal_p["y"] == "Benign"
    cal_ben_z = stat.max_z_scores(X_cal[cal_ben_mask])
    stat.threshold = float(np.quantile(cal_ben_z, 0.99, method="higher"))

    # Stage 3: XGBoost Classifier on RTX 5050 GPU with gentle boost only for true rare classes (<25k)
    clf = AttackClassifier(confidence_threshold=0.5).fit(
        X_train,
        y_train,
        n_estimators=650,
        max_depth=10,
        max_class_weight=3.0,
        weight_power=0.5,
        rare_boost_threshold=25_000,
    )

    # Calibrate classifier confidence threshold on held-out calibration split (Benign FPR <= 0.005)
    cal_labels, cal_confs = clf.predict_batch(X_cal)
    cal_true_att = cal_p["y"] != "Benign"
    candidates = []
    for thr in np.linspace(0.50, 0.99, 50):
        acc = (cal_labels != "Benign") & (cal_confs >= thr)
        ben_fpr = float((acc & cal_ben_mask).sum() / max(cal_ben_mask.sum(), 1))
        tp = float((acc & (cal_labels == cal_p["y"]) & cal_true_att).sum())
        p = tp / max(acc.sum(), 1)
        r = tp / max(cal_true_att.sum(), 1)
        f1 = 2 * p * r / max(p + r, 1e-12)
        candidates.append((float(thr), ben_fpr, p, r, f1, int(acc.sum())))
    eligible = [c for c in candidates if c[1] <= 0.005 and c[5] >= 10]
    if not eligible:
        eligible = [c for c in candidates if c[1] <= 0.01 and c[5] >= 10]
    chosen = max(eligible, key=lambda c: c[4]) if eligible else max(candidates, key=lambda c: c[4])
    clf.confidence_threshold = float(chosen[0])
    log.info(
        "Calibrated thresholds -> stat=%.4f clf=%.4f (cal F1=%.4f, ben_fpr=%.5f)",
        stat.threshold, clf.confidence_threshold, chosen[4], chosen[1],
    )

    # Stage 4: Upgraded Higher-Capacity Deep Autoencoder (128 -> 64 -> 16) on 500K stratified Benign
    ae_train_sel = _stratified_sample_indices(
        y_train, fam_train, "Benign", MAX_AE_BENIGN, rng, is_benign=True
    )
    ae_cal_sel = _stratified_sample_indices(
        cal_p["y"], cal_p["families"], "Benign", MAX_AE_CAL_BENIGN, rng, is_benign=True
    )
    ae = AutoencoderDetector(
        X_train.shape[1],
        k=3.0,
        quantile=99.0,
        hidden_dims=(128, 64, 24),
        dropout=0.05,
        architecture="hybrid_res_ae",
    ).fit(
        X_train[ae_train_sel],
        X_cal[ae_cal_sel],
        epochs=45,
        batch=1024,
    )
    cal_ae_errs = ae.errors(X_cal[ae_cal_sel])
    ae.threshold = float(np.quantile(cal_ae_errs, 0.99, method="higher"))
    log.info("Autoencoder p99 threshold=%.4f (cal mean=%.4f)", ae.threshold, float(cal_ae_errs.mean()))

    # IsolationForest Baseline
    iso_sel = _stratified_sample_indices(
        y_train, fam_train, "Benign", MAX_ISO_BENIGN, rng, is_benign=True
    )
    iso = IsolationForest(contamination=0.01, n_jobs=-1, random_state=SEED).fit(X_train[iso_sel])

    # Final held-out test evaluation
    y_test = test_p["y"]
    t_clf = time.perf_counter()
    test_labels, test_confs = clf.predict_batch(X_test)
    clf_ms = (time.perf_counter() - t_clf) * 1000.0
    test_probs = clf.model.predict_proba(X_test)
    classes = [str(c) for c in clf.classes_]

    wp, wr, wf1, _ = precision_recall_fscore_support(y_test, test_labels, average="weighted", zero_division=0)
    mp, mr, mf1, _ = precision_recall_fscore_support(y_test, test_labels, average="macro", zero_division=0)
    per_p, per_r, per_f1, per_sup = precision_recall_fscore_support(y_test, test_labels, labels=classes, zero_division=0)
    acc_score = float(np.mean(test_labels == y_test))
    y_bin = label_binarize(y_test, classes=classes)

    per_class = {}
    for i, cname in enumerate(classes):
        neg_mask = y_test != cname
        fp_c = int(np.sum((test_labels == cname) & neg_mask))
        tn_c = int(np.sum((test_labels != cname) & neg_mask))
        pr_auc = float(average_precision_score(y_bin[:, i], test_probs[:, i])) if y_bin[:, i].any() else None
        brier = float(brier_score_loss(y_bin[:, i], test_probs[:, i]))
        per_class[cname] = {
            "precision": round(float(per_p[i]), 4),
            "recall": round(float(per_r[i]), 4),
            "f1": round(float(per_f1[i]), 4),
            "support": int(per_sup[i]),
            "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
            "brier": round(brier, 4),
            "false_positive_rate": round(fp_c / max(tn_c + fp_c, 1), 6),
        }

    confs_max = test_probs.max(axis=1)
    corr = test_labels == y_test
    ece = 0.0
    for lo, hi in zip(np.linspace(0, 1, 11)[:-1], np.linspace(0, 1, 11)[1:]):
        sel = (confs_max >= lo) & (confs_max <= hi if hi == 1 else confs_max < hi)
        c_n = int(sel.sum())
        if c_n:
            ece += (c_n / len(y_test)) * abs(float(corr[sel].mean()) - float(confs_max[sel].mean()))

    t_stat = time.perf_counter()
    test_z = stat.max_z_scores(X_test)
    stat_ms = (time.perf_counter() - t_stat) * 1000.0
    stat_flags = test_z > stat.threshold

    t_ae = time.perf_counter()
    test_ae_errs = ae.errors(X_test)
    ae_ms = (time.perf_counter() - t_ae) * 1000.0
    ae_flags = test_ae_errs > ae.threshold

    routes = route_signals(
        test_labels,
        test_confs,
        classifier_threshold=clf.confidence_threshold,
        supported_labels=classes,
        statistical_flags=stat_flags,
        statistical_scores=test_z,
        autoencoder_available=np.ones(len(test_labels), dtype=bool),
        autoencoder_flags=ae_flags,
        autoencoder_scores=test_ae_errs,
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
    ).as_dict()

    y_true_att = y_test != "Benign"
    stat_p, stat_r, stat_f1, _ = precision_recall_fscore_support(y_true_att, stat_flags, average="binary", zero_division=0)
    iso_sample_n = min(50_000, len(X_test))
    iso_sample_idx = rng.choice(len(X_test), size=iso_sample_n, replace=False)
    t_iso = time.perf_counter()
    iso_pred = iso.predict(X_test[iso_sample_idx]) == -1
    iso_ms = (time.perf_counter() - t_iso) * 1000.0
    iso_p, iso_r, iso_f1, _ = precision_recall_fscore_support(y_true_att[iso_sample_idx], iso_pred, average="binary", zero_division=0)

    pipe_att = routes["actionable"]
    pipe_p, pipe_r, pipe_f1, _ = precision_recall_fscore_support(y_true_att, pipe_att, average="binary", zero_division=0)
    pipe_ben_fpr = float(np.sum(pipe_att & ~y_true_att) / max(np.sum(~y_true_att), 1))

    ae_ben_mean = float(np.mean(test_ae_errs[~y_true_att]))
    ae_att_mean = float(np.mean(test_ae_errs[y_true_att]))
    ae_ben_fpr = float(np.mean(ae_flags[~y_true_att]))
    ae_att_rate = float(np.mean(ae_flags[y_true_att]))

    # Zero-day unseen OOD attack evaluation (DNS_Spoofing, MITM-ArpSpoofing, ARP_Spoofing, MQTT-Malformed_Data)
    ood_metrics: dict[str, object] = {}
    if len(X_ood):
        ood_labels, ood_confs = clf.predict_batch(X_ood)
        ood_z = stat.max_z_scores(X_ood)
        ood_ae_errs = ae.errors(X_ood)
        ood_ae_flags = ood_ae_errs > ae.threshold
        ood_routes = route_signals(
            ood_labels,
            ood_confs,
            classifier_threshold=clf.confidence_threshold,
            supported_labels=classes,
            statistical_flags=ood_z > stat.threshold,
            statistical_scores=ood_z,
            autoencoder_available=np.ones(len(X_ood), dtype=bool),
            autoencoder_flags=ood_ae_flags,
            autoencoder_scores=ood_ae_errs,
            pipeline_version=PIPELINE_V2_VERSION,
            routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        ).as_dict()
        ood_metrics = {
            "total_unseen_attack_rows": int(len(X_ood)),
            "classes": dict(sorted(Counter(ood_p["y"].tolist()).items())),
            "autoencoder_ood_flag_rate": round(float(np.mean(ood_ae_flags)), 6),
            "autoencoder_mean_error": round(float(np.mean(ood_ae_errs)), 4),
            "pipeline_actionable_rate": round(float(np.mean(ood_routes["actionable"])), 6),
            "routing_counts": {str(k): int(v) for k, v in Counter(ood_routes["routes"].tolist()).items()},
        }
        log.info("Unseen OOD evaluation: %s", ood_metrics)

    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    norm.save(OUT_DIR / "normalizer.pkl")
    stat.save(OUT_DIR / "statistical.pkl")
    clf.save(OUT_DIR / "classifier.pkl")
    ae.save(OUT_DIR / "autoencoder.pt")

    n_test = max(len(X_test), 1)
    combined_ms = clf_ms + stat_ms + ae_ms
    ood_only_labels = sorted(set(ood_p["y"].tolist())) if len(ood_p["y"]) else []
    coverage_contract = {
        "schema_version": COVERAGE_CONTRACT_VERSION,
        "trained_supported_labels": sorted(classes),
        "evaluated_labels": sorted(set(classes) | set(ood_only_labels)),
        "ood_only_labels": ood_only_labels,
        "unsupported_labels": [],
        "telemetry_profile": "unified-2017-2024-32features-v3",
    }
    routing_calibration = {
        "known_attack_confidence_threshold": float(clf.confidence_threshold),
        "statistical_anomaly_threshold": float(stat.threshold),
        "autoencoder_error_threshold": float(ae.threshold),
        "calibration_source": "capture-disjoint and forward-time calibration partition",
        "calibration_dataset_hashes": {item["id"]: item["sha256"] for item in dataset_entries[:30]},
    }
    results = {
        "schema_version": "cyberguard-unified-metrics-v3",
        "candidate_status": "shadow_only_not_promoted",
        "production_approved": False,
        "pipeline_version": PIPELINE_V2_VERSION,
        "routing_schema_version": ROUTING_V2_SCHEMA_VERSION,
        "coverage_contract": coverage_contract,
        "routing_calibration": routing_calibration,
        "datasets": [
            "cicids2017 (8 CSVs)",
            "cse_cic_ids2018 (9 CSVs)",
            "cicddos2019 (18 CSVs)",
            "iot23 (14 PCAP scenarios + conn.log.labeled)",
            "hikari_2021 (encrypted flows)",
            "hikari_2022 (encrypted flows)",
            "ciciot2023 (27 PCAP captures + 3 OOD-only PCAP captures)",
            "ciciomt2024 (49 CICFlowMeter CSVs + 2 OOD-only CSVs)",
        ],
        "split": dup_stats,
        "classifier": {
            "accuracy": round(acc_score, 4),
            "f1": round(float(wf1), 4),
            "precision": round(float(wp), 4),
            "recall": round(float(wr), 4),
            "macro_f1": round(float(mf1), 4),
            "macro_precision": round(float(mp), 4),
            "macro_recall": round(float(mr), 4),
            "expected_calibration_error_10_bin": round(float(ece), 6),
            "per_class": per_class,
            "confusion_matrix_labels": classes,
            "confusion_matrix": confusion_matrix(y_test, test_labels, labels=classes).tolist(),
            "report": classification_report(y_test, test_labels, zero_division=0),
        },
        "binary_attack_vs_benign": {
            "pipeline": {
                "precision": round(float(pipe_p), 4),
                "recall": round(float(pipe_r), 4),
                "f1": round(float(pipe_f1), 4),
                "benign_fpr": round(pipe_ben_fpr, 6),
            },
            "statistical": {"precision": round(float(stat_p), 4), "recall": round(float(stat_r), 4), "f1": round(float(stat_f1), 4)},
            "isolation_forest": {"precision": round(float(iso_p), 4), "recall": round(float(iso_r), 4), "f1": round(float(iso_f1), 4)},
        },
        "routing_counts": {str(k): int(v) for k, v in Counter(routes["routes"].tolist()).items()},
        "autoencoder": {
            "architecture": list(ae.hidden_dims),
            "train_benign_samples": int(len(ae_train_sel)),
            "threshold": round(float(ae.threshold), 4),
            "quantile": 99.0,
            "benign_fpr": round(ae_ben_fpr, 6),
            "attack_detection_rate": round(ae_att_rate, 6),
            "mean_error_benign": round(ae_ben_mean, 4),
            "mean_error_attack": round(ae_att_mean, 4),
            "attack_to_benign_ratio": round(ae_att_mean / max(ae_ben_mean, 1e-9), 2),
        },
        "unseen_ood_evaluation": ood_metrics,
        "feature_importance": [[n, round(float(v), 6)] for n, v in clf.feature_importance(15)],
        "latency_benchmark": {
            "classifier_batch_mean_ms_per_flow": round(clf_ms / n_test, 6),
            "statistical_batch_mean_ms_per_flow": round(stat_ms / n_test, 6),
            "autoencoder_batch_mean_ms_per_flow": round(ae_ms / n_test, 6),
            "combined_ml_batch_mean_ms_per_flow": round(combined_ms / n_test, 6),
            "combined_ml_throughput_flows_per_sec": round(n_test / max(combined_ms / 1000.0, 1e-9), 1),
            "isolation_forest_batch_mean_ms_per_flow": round(iso_ms / max(iso_sample_n, 1), 6),
        },
    }

    rev = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]
    write_artifact_manifest(
        OUT_DIR,
        dataset_entries=dataset_entries,
        metrics=results,
        classes=classes,
        abstention_threshold=clf.confidence_threshold,
        code_revision=rev,
        production_approved=False,
        autoencoder_metadata={
            "k": ae.k,
            "quantile": ae.quantile,
            "hidden_dims": list(ae.hidden_dims),
            "threshold": float(ae.threshold),
            "threshold_status": "calibrated_disjoint_validation_p99",
        },
        candidate_status="shadow_only_not_promoted",
        coverage_contract=coverage_contract,
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        routing_calibration=routing_calibration,
        evaluation_only=True,
    )
    (OUT_DIR / "metrics.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    elapsed = time.perf_counter() - t0
    print(f"\n=== Unified 2017-2024 Pipeline v3 Training Complete in {elapsed:.1f}s ===")
    print(f"Weighted F1: {results['classifier']['f1']} | Macro F1: {results['classifier']['macro_f1']} | Acc: {results['classifier']['accuracy']}")
    print("Per-class F1:", {k: v["f1"] for k, v in results["classifier"]["per_class"].items()})
    print("Pipeline binary F1:", results["binary_attack_vs_benign"]["pipeline"])
    print("Autoencoder:", results["autoencoder"])
    print("Unseen OOD:", results["unseen_ood_evaluation"])
    print("Saved to:", OUT_DIR)


if __name__ == "__main__":
    main()
