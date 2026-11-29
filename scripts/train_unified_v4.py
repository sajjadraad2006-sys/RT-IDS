"""Train and evaluate unified Track 3 CPS Pipeline v4 candidate (46 PCAP-native features).

Exclusively trains on PCAP-derived 46-feature caches (``data/datasets/unified_v4_cache/``)
with zero legacy-CSV zero-fill mixing:
  - Stage 1: Normalizer (``FEATURE_NAMES_V4``, 46 features)
  - Stage 2: Statistical Z-score filter (p99 calibration)
  - Stage 3: AttackClassifier (XGBoost CUDA + LightGBM ensemble, early stopping on
             disjoint calibration split, post-hoc temperature scaling)
  - Stage 4: HybridResAE v2 (46 -> 128 -> 64 -> 12, k=24 multi-centroid Mahalanobis)
"""
from __future__ import annotations

from collections import Counter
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

from backend.detection.autoencoder import AutoencoderDetector  # noqa: E402
from backend.detection.classifier import AttackClassifier  # noqa: E402
from backend.detection.features import FEATURE_NAMES_V4, FEATURE_SCHEMA_V4  # noqa: E402
from backend.detection.integrity import (  # noqa: E402
    COVERAGE_CONTRACT_VERSION,
    PIPELINE_V2_VERSION,
    ROUTING_V2_SCHEMA_VERSION,
    sha256_file,
    validate_artifact_bundle,
    write_artifact_manifest,
)
from backend.detection.normalizer import Normalizer  # noqa: E402
from backend.detection.router import route_signals  # noqa: E402
from backend.detection.statistical import StatisticalFilter  # noqa: E402
from scripts.train_unified_v3 import (  # noqa: E402
    MAX_AE_BENIGN,
    MAX_AE_CAL_BENIGN,
    MAX_ISO_BENIGN,
    MAX_TRAIN_BENIGN,
    MAX_TRAIN_PER_ATTACK_CLASS,
    SEED,
    _chrono_split_indices,
    _dataset_family,
    _stratified_sample_indices,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cyberguard.unified_v4")

CACHE_V4_DIR = BASE_DIR / "data" / "datasets" / "unified_v4_cache"
OUT_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-unified-cps-v4"
N_FEATURES_V4 = len(FEATURE_NAMES_V4)


def main() -> None:
    t0 = time.perf_counter()
    np.random.seed(SEED)
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)

    cache_files = sorted(CACHE_V4_DIR.glob("*.npz"))
    if not cache_files:
        raise FileNotFoundError(f"No v4 .npz caches found in {CACHE_V4_DIR}. Run scripts/prepare_v4_pcap_caches.py first.")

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
            X, y, rh, nh = d["X"], d["y"], d["row_hashes"], d["near_hashes"]
        if len(y) == 0:
            continue
        if X.shape[1] != N_FEATURES_V4:
            raise ValueError(f"{cpath.name} has {X.shape[1]} features, expected {N_FEATURES_V4}")
        fam_arr = np.full(len(y), fam, dtype="U24")
        if cpath.name.startswith("ood_"):
            part_buckets["ood_test"].append((X, y, rh, nh, fam_arr))
        else:
            splits = _chrono_split_indices(y)
            for pname, idxs in splits.items():
                if len(idxs):
                    part_buckets[pname].append((X[idxs], y[idxs], rh[idxs], nh[idxs], fam_arr[idxs]))

    log.info("Loaded %d v4 PCAP captures; performing global label-independent deduplication...", len(cache_files))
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
        part_buckets[pname] = []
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
                "X": np.empty((0, N_FEATURES_V4), dtype=np.float32),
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

    train_p, cal_p, test_p, ood_p = (
        partitions["training"],
        partitions["calibration"],
        partitions["final_test"],
        partitions["ood_test"],
    )

    if not set(map(int, train_p["row_hashes"])).isdisjoint(set(map(int, test_p["row_hashes"]))):
        raise RuntimeError("Train/test exact hash overlap detected!")
    if not set(map(int, train_p["near_hashes"])).isdisjoint(set(map(int, test_p["near_hashes"]))):
        raise RuntimeError("Train/test near hash overlap detected!")

    avail_classes = sorted(set(train_p["y"].tolist()) & set(cal_p["y"].tolist()) & set(test_p["y"].tolist()))
    sel_parts = [
        _stratified_sample_indices(train_p["y"], train_p["families"], "Benign", MAX_TRAIN_BENIGN, rng, is_benign=True)
    ]
    for cls in sorted(set(avail_classes) - {"Benign"}):
        sel_parts.append(
            _stratified_sample_indices(train_p["y"], train_p["families"], cls, MAX_TRAIN_PER_ATTACK_CLASS, rng, is_benign=False)
        )
    sel_train = np.sort(np.concatenate(sel_parts))
    X_train_raw = train_p["X"][sel_train]
    y_train = train_p["y"][sel_train]
    fam_train = train_p["families"][sel_train]
    log.info("Stratified v4 training fit rows: %d | dist=%s", len(y_train), dict(sorted(Counter(y_train.tolist()).items())))

    del partitions["training"]
    gc.collect()

    # Keep only rows belonging to trained classes for classifier early-stopping & evaluation
    cal_mask_cls = np.isin(cal_p["y"], avail_classes)
    test_mask_cls = np.isin(test_p["y"], avail_classes)

    benign_train_mask = y_train == "Benign"
    norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4).fit(X_train_raw[benign_train_mask])
    X_train = norm.transform(X_train_raw)
    X_cal = norm.transform(cal_p["X"][cal_mask_cls])
    y_cal = cal_p["y"][cal_mask_cls]
    fam_cal = cal_p["families"][cal_mask_cls]
    X_test = norm.transform(test_p["X"][test_mask_cls])
    y_test = test_p["y"][test_mask_cls]
    X_ood = norm.transform(ood_p["X"]) if len(ood_p["X"]) else np.empty((0, N_FEATURES_V4), dtype=np.float32)

    stat = StatisticalFilter(threshold=3.0).fit(X_train[benign_train_mask])
    cal_ben_mask = y_cal == "Benign"
    stat.threshold = float(np.quantile(stat.max_z_scores(X_cal[cal_ben_mask]), 0.99, method="higher"))

    # Split calibration 50/50 (shuffled) between early-stopping/temperature & threshold calibration
    cal_perm = rng.permutation(len(X_cal))
    cal_mid = max(1, len(cal_perm) // 2)
    X_cal_es, y_cal_es = X_cal[cal_perm[:cal_mid]], y_cal[cal_perm[:cal_mid]]
    X_cal_thr, y_cal_thr = X_cal[cal_perm[cal_mid:]], y_cal[cal_perm[cal_mid:]]
    cal_thr_ben_mask = y_cal_thr == "Benign"

    clf = AttackClassifier(confidence_threshold=0.5).fit(
        X_train,
        y_train,
        n_estimators=650,
        max_depth=10,
        max_class_weight=3.0,
        weight_power=0.5,
        rare_boost_threshold=25_000,
        validation_data=(X_cal_es, y_cal_es),
        early_stopping_rounds=25,
        use_lightgbm=True,
        lgb_weight=0.35,
        calibrate_temperature=True,
    )

    cal_labels, cal_confs = clf.predict_batch(X_cal_thr)
    cal_true_att = y_cal_thr != "Benign"
    candidates = []
    for thr in np.linspace(0.50, 0.99, 50):
        acc = (cal_labels != "Benign") & (cal_confs >= thr)
        ben_fpr = float((acc & cal_thr_ben_mask).sum() / max(cal_thr_ben_mask.sum(), 1))
        tp = float((acc & (cal_labels == y_cal_thr) & cal_true_att).sum())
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
        "Calibrated thresholds -> stat=%.4f clf=%.4f temp=%.3f (cal F1=%.4f, ben_fpr=%.5f)",
        stat.threshold, clf.confidence_threshold, clf.temperature, chosen[4], chosen[1],
    )

    # Stage 4: HybridResAE v2 (46 -> 128 -> 64 -> 12, k=24 multi-centroid Mahalanobis)
    ae_train_sel = _stratified_sample_indices(y_train, fam_train, "Benign", MAX_AE_BENIGN, rng, is_benign=True)
    ae_cal_sel = _stratified_sample_indices(y_cal, fam_cal, "Benign", MAX_AE_CAL_BENIGN, rng, is_benign=True)
    X_ae_cal = X_cal[ae_cal_sel]
    X_ae_cal_shuf = X_ae_cal[rng.permutation(len(X_ae_cal))]
    ae_mid = max(1, len(X_ae_cal_shuf) // 2)
    X_ae_cal_stats = X_ae_cal_shuf[:ae_mid]
    X_ae_cal_thresh = X_ae_cal_shuf[ae_mid:] if ae_mid < len(X_ae_cal_shuf) else X_ae_cal_shuf

    ae = AutoencoderDetector(
        N_FEATURES_V4,
        k=3.0,
        quantile=99.0,
        hidden_dims=(128, 64, 12),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=24,
    ).fit(X_train[ae_train_sel], X_ae_cal_stats, epochs=40, batch=1024, lr=1.5e-3)
    cal_ae_errs = ae.errors(X_ae_cal_thresh)
    ae.threshold = float(np.quantile(cal_ae_errs, 0.99, method="higher"))
    log.info("HybridResAE v4 p99 threshold=%.4f (cal mean=%.4f)", ae.threshold, float(cal_ae_errs.mean()))

    iso_sel = _stratified_sample_indices(y_train, fam_train, "Benign", MAX_ISO_BENIGN, rng, is_benign=True)
    iso = IsolationForest(contamination=0.01, n_jobs=-1, random_state=SEED).fit(X_train[iso_sel])

    # Final held-out test evaluation
    t_clf = time.perf_counter()
    test_labels, test_confs = clf.predict_batch(X_test)
    clf_ms = (time.perf_counter() - t_clf) * 1000.0
    test_probs = clf.predict_proba(X_test)
    classes = [str(c) for c in clf.classes_]

    wp, wr, wf1, _ = precision_recall_fscore_support(y_test, test_labels, average="weighted", zero_division=0)
    mp, mr, mf1, _ = precision_recall_fscore_support(y_test, test_labels, average="macro", zero_division=0)
    per_p, per_r, per_f1, per_sup = precision_recall_fscore_support(y_test, test_labels, labels=classes, zero_division=0)
    acc_score = float(np.mean(test_labels == y_test))
    y_bin = label_binarize(y_test, classes=classes)
    if y_bin.shape[1] == 1 and len(classes) == 2:
        y_bin = np.hstack([1 - y_bin, y_bin])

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
        log.info("Unseen v4 OOD evaluation: %s", ood_metrics)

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
        "telemetry_profile": "unified-cps-46features-v4",
    }
    routing_calibration = {
        "known_attack_confidence_threshold": float(clf.confidence_threshold),
        "statistical_anomaly_threshold": float(stat.threshold),
        "autoencoder_error_threshold": float(ae.threshold),
        "calibration_source": "capture-disjoint and forward-time PCAP-native calibration partition",
        "calibration_dataset_hashes": {item["id"]: item["sha256"] for item in dataset_entries[:30]},
    }
    results = {
        "schema_version": "cyberguard-unified-metrics-v4",
        "feature_schema_version": FEATURE_SCHEMA_V4,
        "n_features": N_FEATURES_V4,
        "candidate_status": "shadow_only_not_promoted",
        "production_approved": False,
        "pipeline_version": PIPELINE_V2_VERSION,
        "routing_schema_version": ROUTING_V2_SCHEMA_VERSION,
        "coverage_contract": coverage_contract,
        "routing_calibration": routing_calibration,
        "split": dup_stats,
        "classifier": {
            "ensemble": "xgboost+lightgbm" if clf.lgb_model is not None else "xgboost",
            "lgb_weight": float(clf.lgb_weight),
            "temperature": round(float(clf.temperature), 4),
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
            "architecture": "hybrid_res_ae",
            "hidden_dims": list(ae.hidden_dims),
            "n_latent_clusters": int(ae.n_latent_clusters),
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
            "architecture": "hybrid_res_ae",
            "hidden_dims": list(ae.hidden_dims),
            "n_latent_clusters": int(ae.n_latent_clusters),
            "threshold": float(ae.threshold),
            "threshold_status": "calibrated_disjoint_validation_p99",
        },
        candidate_status="shadow_only_not_promoted",
        coverage_contract=coverage_contract,
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        routing_calibration=routing_calibration,
        evaluation_only=True,
        feature_schema_version=FEATURE_SCHEMA_V4,
    )
    validate_artifact_bundle(OUT_DIR)
    (OUT_DIR / "metrics.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    elapsed = time.perf_counter() - t0
    print(f"\n=== Unified CPS Track 3 (v4, 46 features) Training Complete in {elapsed:.1f}s ===")
    print(f"Weighted F1: {results['classifier']['f1']} | Macro F1: {results['classifier']['macro_f1']} | Acc: {results['classifier']['accuracy']}")
    print("Per-class F1:", {k: v["f1"] for k, v in results["classifier"]["per_class"].items()})
    print("Pipeline binary F1:", results["binary_attack_vs_benign"]["pipeline"])
    print("Autoencoder:", results["autoencoder"])
    print("Unseen OOD:", results["unseen_ood_evaluation"])
    print("Top-10 features:", results["feature_importance"][:10])


if __name__ == "__main__":
    main()
