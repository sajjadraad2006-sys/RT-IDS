"""Upgrade only Stage 4 Autoencoder on candidate-unified-2017-2024-v3 using HybridResAE.

Reuses the exact saved Normalizer, StatisticalFilter, and XGBoost Classifier
from candidate-unified-2017-2024-v3, trains the new Denoising Residual +
Feature-Standardized + Latent Mahalanobis Autoencoder on 500K stratified Benign
flows, recalibrates p99 threshold on 150K stratified calibration Benign flows,
and updates metrics.json + artifact_manifest.json atomically.
"""
from __future__ import annotations

import argparse
from collections import Counter
import gc
import hashlib
import json
import logging
from pathlib import Path
import sys
import time

import numpy as np
import torch
from sklearn.metrics import precision_recall_fscore_support

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.autoencoder import AutoencoderDetector  # noqa: E402
from backend.detection.integrity import (  # noqa: E402
    PIPELINE_V2_VERSION,
    ROUTING_V2_SCHEMA_VERSION,
    sha256_file,
    validate_artifact_bundle,
    write_artifact_manifest,
)
from backend.detection.router import route_signals  # noqa: E402
from backend.detection.shadow import _load_bundle  # noqa: E402
from scripts.train_unified_v3 import (  # noqa: E402
    CACHE_V2_DIR,
    CACHE_V3_DIR,
    MAX_AE_BENIGN,
    MAX_AE_CAL_BENIGN,
    OUT_DIR,
    SEED,
    _chrono_split_indices,
    _dataset_family,
    _stratified_sample_indices,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cyberguard.upgrade_ae_v3")


def main() -> None:
    parser = argparse.ArgumentParser(description="Upgrade Stage 4 HybridResAE on candidate-unified-2017-2024-v3.")
    parser.add_argument("--bottleneck", type=int, default=12, help="Latent bottleneck dimension (default: 12).")
    parser.add_argument("--clusters", type=int, default=24, help="Multi-centroid Mahalanobis clusters (default: 24).")
    parser.add_argument("--epochs", type=int, default=40, help="Training epochs (default: 40).")
    args = parser.parse_args()

    t0 = time.perf_counter()
    np.random.seed(SEED)
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)

    metadata, norm, stat, clf, _old_ae = _load_bundle(OUT_DIR)
    results = json.loads((OUT_DIR / "metrics.json").read_text(encoding="utf-8"))

    cache_files = sorted(CACHE_V2_DIR.glob("*.npz")) + sorted(CACHE_V3_DIR.glob("*.npz"))
    part_buckets: dict[str, list] = {"training": [], "calibration": [], "final_test": [], "ood_test": []}
    dataset_entries = []
    for cpath in cache_files:
        fam = _dataset_family(cpath.name)
        dataset_entries.append({"id": cpath.stem[:56], "sha256": sha256_file(cpath)})
        with np.load(cpath, allow_pickle=False) as d:
            X, y, rh, nh = d["X"], d["y"], d["row_hashes"], d["near_hashes"]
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

    seen_exact: set[int] = set()
    seen_near: set[int] = set()
    partitions: dict[str, dict] = {}
    for pname in ("training", "calibration", "final_test", "ood_test"):
        Xs, ys, fams = [], [], []
        for X_b, y_b, rh_b, nh_b, fam_b in part_buckets[pname]:
            keep = np.zeros(len(y_b), dtype=bool)
            for i in range(len(y_b)):
                ev, nv = int(rh_b[i]), int(nh_b[i])
                if ev in seen_exact or nv in seen_near:
                    continue
                seen_exact.add(ev)
                seen_near.add(nv)
                keep[i] = True
            if keep.any():
                Xs.append(X_b[keep])
                ys.append(y_b[keep])
                fams.append(fam_b[keep])
        part_buckets[pname] = []
        partitions[pname] = {
            "X": np.concatenate(Xs) if Xs else np.empty((0, 32), dtype=np.float32),
            "y": np.concatenate(ys) if ys else np.empty(0, dtype="U24"),
            "families": np.concatenate(fams) if fams else np.empty(0, dtype="U24"),
        }
    del seen_exact, seen_near
    gc.collect()

    train_p, cal_p, test_p, ood_p = (
        partitions["training"],
        partitions["calibration"],
        partitions["final_test"],
        partitions["ood_test"],
    )

    ae_train_sel = _stratified_sample_indices(train_p["y"], train_p["families"], "Benign", MAX_AE_BENIGN, rng, is_benign=True)
    ae_cal_sel = _stratified_sample_indices(cal_p["y"], cal_p["families"], "Benign", MAX_AE_CAL_BENIGN, rng, is_benign=True)
    X_ae_train = norm.transform(train_p["X"][ae_train_sel])
    X_ae_cal = norm.transform(cal_p["X"][ae_cal_sel])
    del partitions["training"], partitions["calibration"]
    gc.collect()

    X_ae_cal_shuf = X_ae_cal[rng.permutation(len(X_ae_cal))]
    ae_cal_mid = max(1, len(X_ae_cal_shuf) // 2)
    X_ae_cal_stats = X_ae_cal_shuf[:ae_cal_mid]
    X_ae_cal_thresh = X_ae_cal_shuf[ae_cal_mid:] if ae_cal_mid < len(X_ae_cal_shuf) else X_ae_cal_shuf

    log.info(
        "Training HybridResAE (128->64->%d, k=%d centroids) on %d stratified Benign rows...",
        args.bottleneck,
        args.clusters,
        len(X_ae_train),
    )
    ae = AutoencoderDetector(
        32,
        k=3.0,
        quantile=99.0,
        hidden_dims=(128, 64, args.bottleneck),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=args.clusters,
    ).fit(X_ae_train, X_ae_cal_stats, epochs=args.epochs, batch=1024, lr=1.5e-3)
    cal_errs = ae.errors(X_ae_cal_thresh)
    ae.threshold = float(np.quantile(cal_errs, 0.99, method="higher"))
    log.info("HybridResAE p99 threshold=%.4f (cal mean=%.4f)", ae.threshold, float(cal_errs.mean()))

    # Re-evaluate Pipeline v2 + Autoencoder on final_test and ood_test
    X_test = norm.transform(test_p["X"])
    y_test = test_p["y"]
    classes = [str(c) for c in clf.classes_]
    test_labels, test_confs = clf.predict_batch(X_test)
    test_z = stat.max_z_scores(X_test)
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
    pipe_att = routes["actionable"]
    pipe_p, pipe_r, pipe_f1, _ = precision_recall_fscore_support(y_true_att, pipe_att, average="binary", zero_division=0)
    pipe_ben_fpr = float(np.sum(pipe_att & ~y_true_att) / max(np.sum(~y_true_att), 1))

    ae_ben_mean = float(np.mean(test_ae_errs[~y_true_att]))
    ae_att_mean = float(np.mean(test_ae_errs[y_true_att]))
    ae_ben_fpr = float(np.mean(ae_flags[~y_true_att]))
    ae_att_rate = float(np.mean(ae_flags[y_true_att]))

    X_ood = norm.transform(ood_p["X"])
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

    ae.save(OUT_DIR / "autoencoder.pt")

    n_test = max(len(X_test), 1)
    results["autoencoder"] = {
        "architecture": "hybrid_res_ae",
        "hidden_dims": list(ae.hidden_dims),
        "n_latent_clusters": int(ae.n_latent_clusters),
        "train_benign_samples": int(len(X_ae_train)),
        "threshold": round(float(ae.threshold), 4),
        "quantile": 99.0,
        "benign_fpr": round(ae_ben_fpr, 6),
        "attack_detection_rate": round(ae_att_rate, 6),
        "mean_error_benign": round(ae_ben_mean, 4),
        "mean_error_attack": round(ae_att_mean, 4),
        "attack_to_benign_ratio": round(ae_att_mean / max(ae_ben_mean, 1e-9), 2),
    }
    results["binary_attack_vs_benign"]["pipeline"] = {
        "precision": round(float(pipe_p), 4),
        "recall": round(float(pipe_r), 4),
        "f1": round(float(pipe_f1), 4),
        "benign_fpr": round(pipe_ben_fpr, 6),
    }
    results["routing_counts"] = {str(k): int(v) for k, v in Counter(routes["routes"].tolist()).items()}
    results["routing_calibration"]["autoencoder_error_threshold"] = float(ae.threshold)
    results["latency_benchmark"]["autoencoder_batch_mean_ms_per_flow"] = round(ae_ms / n_test, 6)
    comb_ms = (
        results["latency_benchmark"]["classifier_batch_mean_ms_per_flow"]
        + results["latency_benchmark"]["statistical_batch_mean_ms_per_flow"]
        + results["latency_benchmark"]["autoencoder_batch_mean_ms_per_flow"]
    )
    results["latency_benchmark"]["combined_ml_batch_mean_ms_per_flow"] = round(comb_ms, 6)
    results["latency_benchmark"]["combined_ml_throughput_flows_per_sec"] = round(1000.0 / max(comb_ms, 1e-9), 1)
    results["unseen_ood_evaluation"] = {
        "total_unseen_attack_rows": int(len(X_ood)),
        "classes": dict(sorted(Counter(ood_p["y"].tolist()).items())),
        "autoencoder_ood_flag_rate": round(float(np.mean(ood_ae_flags)), 6),
        "autoencoder_mean_error": round(float(np.mean(ood_ae_errs)), 4),
        "pipeline_actionable_rate": round(float(np.mean(ood_routes["actionable"])), 6),
        "routing_counts": {str(k): int(v) for k, v in Counter(ood_routes["routes"].tolist()).items()},
    }

    (OUT_DIR / "metrics.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_artifact_manifest(
        OUT_DIR,
        dataset_entries=[{"id": k, "sha256": v} for k, v in results["routing_calibration"]["calibration_dataset_hashes"].items()],
        metrics=results,
        classes=classes,
        abstention_threshold=clf.confidence_threshold,
        code_revision=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16],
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
        coverage_contract=results["coverage_contract"],
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        routing_calibration=results["routing_calibration"],
        evaluation_only=True,
    )
    validate_artifact_bundle(OUT_DIR)
    print(f"\n=== HybridResAE Upgrade Complete in {time.perf_counter() - t0:.1f}s ===")
    print("Autoencoder:", results["autoencoder"])
    print("Pipeline binary:", results["binary_attack_vs_benign"]["pipeline"])
    print("Unseen OOD:", results["unseen_ood_evaluation"])


if __name__ == "__main__":
    main()
