"""Stage 3: Train CyberGuard CPS v4 on synchronized S7-1500 Level Control data & run Ablation study.

Uses capture-disjoint evaluation:
- Run 1 (``data/datasets/ics_level_control/manifest.json``): Fit PhysicalTwinMonitor
  on pure Benign runs, extract 46-feature PCAP+Telemetry flows, split into
  chronological Train (75%) and Calibration (25%) partitions.
- Run 2 (``data/datasets/ics_level_control/eval_heldout/manifest.json``): Unseen
  held-out captures with distinct fault intensities and explicit Recovery exclusion.

Evaluates 4 ablation configurations on the exact same Run 2 held-out flows:
  1. Network-32 Only (legacy 32 flow features)
  2. Network + Temporal/L2 + OT Protocol (44 features, no Physical Twin)
  3. Physical Twin Only (2 features: residual + actuation_safety_conflict)
  4. Full CyberGuard CPS v4 (all 46 features)
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import logging
from pathlib import Path
import shutil
import sys
import time

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.autoencoder import AutoencoderDetector  # noqa: E402
from backend.detection.classifier import AttackClassifier  # noqa: E402
from backend.detection.deduplication import canonical_feature_hashes  # noqa: E402
from backend.detection.features import FEATURE_NAMES, FEATURE_NAMES_V4, FEATURE_SCHEMA_V4  # noqa: E402
from backend.detection.integrity import (  # noqa: E402
    COVERAGE_CONTRACT_VERSION,
    PIPELINE_V2_VERSION,
    ROUTING_V2_SCHEMA_VERSION,
    sha256_file,
    validate_artifact_bundle,
    write_artifact_manifest,
)
from backend.detection.normalizer import Normalizer  # noqa: E402
from backend.detection.pcap_extractor import align_flows_with_telemetry, extract_pcap_flows  # noqa: E402
from backend.detection.router import route_signals  # noqa: E402
from backend.detection.statistical import StatisticalFilter  # noqa: E402
from backend.safety.physical_twin import PhysicalTwinMonitor  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cyberguard.train_ics")

PLANT_COLS = ["Level", "Flow", "Fill_Valve", "Discharge_Valve", "Setpoint"]
RUN1_DIR = BASE_DIR / "data" / "datasets" / "ics_level_control"
RUN2_DIR = RUN1_DIR / "eval_heldout"
CACHE_DIR = RUN1_DIR / "caches"
OUT_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-ics-level-control-v4"
SEED = 42


def _resolve_path(raw: str, base_dir: Path) -> Path:
    p = Path(raw)
    if p.is_file():
        return p
    return base_dir / p.name


def _load_capture_bundle(
    manifest_path: Path,
    twin: PhysicalTwinMonitor,
    *,
    idle_timeout_sec: float = 1.0,
    active_timeout_sec: float = 0.95,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[dict]]:
    base_dir = manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    X_parts: list[np.ndarray] = []
    y_parts: list[str] = []
    ts_parts: list[np.ndarray] = []
    meta_dicts: list[dict] = []

    for sc in manifest["scenarios"]:
        csv_path = _resolve_path(sc["csv"], base_dir)
        pcap_path = _resolve_path(sc["pcap"], base_dir)
        df = pd.read_csv(csv_path)
        lbls = df["label"].astype(str).tolist()
        # Run 1 marked post-attack recovery as "Benign" prior to explicit Recovery labeling;
        # relabel any row at/after attack_end_epoch as Recovery so Benign stays uncontaminated.
        if sc.get("attack_end_epoch") is not None:
            end_ep = float(sc["attack_end_epoch"])
            ts_arr = df["timestamp_epoch"].to_numpy(dtype=np.float64)
            lbls = [
                "Recovery" if (t >= end_ep and lbl == "Benign") else lbl
                for t, lbl in zip(ts_arr, lbls)
            ]

        X_raw, ts_ns, flow_dicts, _stats = extract_pcap_flows(
            pcap_path,
            idle_timeout_sec=idle_timeout_sec,
            active_timeout_sec=active_timeout_sec,
            schema_version="v4",
        )
        if len(X_raw) == 0:
            continue
        X_fused, flow_labels = align_flows_with_telemetry(
            X_raw,
            flow_dicts,
            df["timestamp_epoch"].to_numpy(dtype=np.float64),
            df[PLANT_COLS].to_numpy(dtype=np.float64),
            twin,
            telemetry_labels=lbls,
        )

        keep = [i for i, lbl in enumerate(flow_labels) if lbl != "Recovery"]
        if not keep:
            continue
        X_parts.append(X_fused[keep])
        ts_parts.append(ts_ns[keep])
        for idx in keep:
            y_parts.append(flow_labels[idx])
            fd = dict(flow_dicts[idx])
            fd["scenario"] = sc["scenario"]
            meta_dicts.append(fd)

    X_all = np.vstack(X_parts).astype(np.float32)
    y_all = np.asarray(y_parts, dtype="U32")
    ts_all = np.concatenate(ts_parts).astype(np.int64)
    return X_all, y_all, ts_all, meta_dicts


def _split_train_cal(
    y: np.ndarray,
    ts_ns: np.ndarray,
    train_frac: float = 0.72,
    scenarios: list[str] | np.ndarray | None = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Chronological per-class (and optional per-scenario) split into Train and Calibration indices."""
    tr_idx: list[int] = []
    cal_idx: list[int] = []
    if scenarios is not None and len(scenarios) == len(y):
        sc_arr = np.asarray(scenarios)
        for cls in sorted(set(y.tolist())):
            for sc_name in sorted(set(sc_arr[y == cls].tolist())):
                grp_idx = np.where((y == cls) & (sc_arr == sc_name))[0]
                if len(grp_idx) < 2:
                    tr_idx.extend(grp_idx.tolist())
                    continue
                grp_order = grp_idx[np.argsort(ts_ns[grp_idx], kind="mergesort")]
                cut = max(1, min(len(grp_order) - 1, int(round(len(grp_order) * train_frac))))
                tr_idx.extend(grp_order[:cut].tolist())
                cal_idx.extend(grp_order[cut:].tolist())
    else:
        for cls in sorted(set(y.tolist())):
            cls_idx = np.where(y == cls)[0]
            cls_order = cls_idx[np.argsort(ts_ns[cls_idx], kind="mergesort")]
            cut = max(1, min(len(cls_order) - 1, int(round(len(cls_order) * train_frac))))
            tr_idx.extend(cls_order[:cut].tolist())
            cal_idx.extend(cls_order[cut:].tolist())
    return np.sort(np.asarray(tr_idx, dtype=np.int64)), np.sort(np.asarray(cal_idx, dtype=np.int64))


def _save_cache(path: Path, X: np.ndarray, y: np.ndarray, ts_ns: np.ndarray) -> str:
    exact_h, near_h = canonical_feature_hashes(X, feature_names=FEATURE_NAMES_V4)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        path,
        X=X,
        y=y,
        timestamps=ts_ns,
        row_hashes=np.asarray(exact_h, dtype=np.uint64),
        near_hashes=np.asarray(near_h, dtype=np.uint64),
    )
    return sha256_file(path)


def _mask_features(X: np.ndarray, active_indices: list[int]) -> np.ndarray:
    """Zero out ablated feature columns while preserving the canonical 46-column shape."""
    out = np.zeros_like(X, dtype=np.float32)
    out[:, active_indices] = X[:, active_indices]
    return out


def _train_and_eval_variant(
    name: str,
    active_indices: list[int],
    X_tr_full: np.ndarray,
    y_tr: np.ndarray,
    X_cal_full: np.ndarray,
    y_cal: np.ndarray,
    X_te_full: np.ndarray,
    y_te: np.ndarray,
    *,
    save_dir: Path | None = None,
) -> dict:
    np.random.seed(SEED)
    X_tr_raw = _mask_features(X_tr_full, active_indices)
    X_cal_raw = _mask_features(X_cal_full, active_indices)
    X_te_raw = _mask_features(X_te_full, active_indices)

    ben_tr = y_tr == "Benign"
    ben_cal = y_cal == "Benign"

    norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4).fit(X_tr_raw[ben_tr])
    X_tr = norm.transform(X_tr_raw)
    X_cal = norm.transform(X_cal_raw)
    X_te = norm.transform(X_te_raw)

    stat = StatisticalFilter(threshold=3.0).fit(X_tr[ben_tr])
    stat_cal_z = stat.max_z_scores(X_cal[ben_cal])
    stat.threshold = float(max(3.5, np.quantile(stat_cal_z, 0.995, method="higher")))

    clf = AttackClassifier(confidence_threshold=0.5).fit(
        X_tr,
        y_tr,
        n_estimators=300,
        max_depth=6,
        max_class_weight=4.0,
        weight_power=0.5,
        validation_data=(X_cal, y_cal),
        early_stopping_rounds=25,
        use_lightgbm=True,
        lgb_weight=0.35,
        calibrate_temperature=True,
    )

    # Calibrate confidence threshold on Calibration split for low benign FPR
    cal_labels, cal_confs = clf.predict_batch(X_cal)
    cal_true_att = y_cal != "Benign"
    best_thr = 0.70
    best_score = -1.0
    for max_fpr in (0.015, 0.03, 0.05):
        for thr in np.linspace(0.50, 0.95, 19):
            acc = (cal_labels != "Benign") & (cal_confs >= thr)
            fpr = float((acc & ben_cal).sum() / max(ben_cal.sum(), 1))
            tp = float((acc & (cal_labels == y_cal) & cal_true_att).sum())
            p = tp / max(acc.sum(), 1)
            r = tp / max(cal_true_att.sum(), 1)
            f1 = 2 * p * r / max(p + r, 1e-12)
            if fpr <= max_fpr and f1 >= best_score - 1e-4:
                best_score = max(best_score, f1)
                best_thr = float(thr)
        if best_score >= 0.0:
            break
    clf.confidence_threshold = best_thr

    ae = AutoencoderDetector(
        len(FEATURE_NAMES_V4),
        k=3.0,
        quantile=99.0,
        hidden_dims=(64, 32, 8),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=8,
    ).fit(X_tr[ben_tr], X_cal[ben_cal], epochs=60, batch=32, lr=2e-3)
    cal_ae_errs = ae.errors(X_cal[ben_cal])
    ae.threshold = float(np.quantile(cal_ae_errs, 0.99, method="higher"))

    # Held-out Run 2 evaluation
    t0 = time.perf_counter()
    te_labels, te_confs = clf.predict_batch(X_te)
    te_probs = clf.predict_proba(X_te)
    te_z = stat.max_z_scores(X_te)
    te_ae_errs = ae.errors(X_te)
    eval_ms = (time.perf_counter() - t0) * 1000.0

    classes = [str(c) for c in clf.classes_]
    routes = route_signals(
        te_labels,
        te_confs,
        classifier_threshold=clf.confidence_threshold,
        supported_labels=classes,
        statistical_flags=te_z > stat.threshold,
        statistical_scores=te_z,
        autoencoder_available=np.ones(len(te_labels), dtype=bool),
        autoencoder_flags=te_ae_errs > ae.threshold,
        autoencoder_scores=te_ae_errs,
        pipeline_version=PIPELINE_V2_VERSION,
        routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
    ).as_dict()

    # Classifier multi-class metrics
    acc = float(np.mean(te_labels == y_te))
    mp, mr, mf1, _ = precision_recall_fscore_support(y_te, te_labels, average="macro", zero_division=0)
    wp, wr, wf1, _ = precision_recall_fscore_support(y_te, te_labels, average="weighted", zero_division=0)
    per_p, per_r, per_f1, per_sup = precision_recall_fscore_support(y_te, te_labels, labels=classes, zero_division=0)
    per_class = {
        cname: {
            "precision": round(float(per_p[i]), 4),
            "recall": round(float(per_r[i]), 4),
            "f1": round(float(per_f1[i]), 4),
            "support": int(per_sup[i]),
        }
        for i, cname in enumerate(classes)
    }

    # Binary detection metrics (Attack vs Benign)
    y_true_att = y_te != "Benign"
    clf_att_prob = 1.0 - te_probs[:, classes.index("Benign")] if "Benign" in classes else te_confs
    roc_auc = float(roc_auc_score(y_true_att, clf_att_prob))
    pr_auc = float(average_precision_score(y_true_att, clf_att_prob))

    pipe_att = routes["actionable"]
    pipe_p, pipe_r, pipe_f1, _ = precision_recall_fscore_support(y_true_att, pipe_att, average="binary", zero_division=0)
    pipe_fpr = float(np.sum(pipe_att & ~y_true_att) / max(np.sum(~y_true_att), 1))

    clf_att = (te_labels != "Benign") & (te_confs >= clf.confidence_threshold)
    clf_p, clf_r, clf_f1, _ = precision_recall_fscore_support(y_true_att, clf_att, average="binary", zero_division=0)
    clf_fpr = float(np.sum(clf_att & ~y_true_att) / max(np.sum(~y_true_att), 1))

    ae_att = te_ae_errs > ae.threshold
    ae_p, ae_r, ae_f1, _ = precision_recall_fscore_support(y_true_att, ae_att, average="binary", zero_division=0)
    ae_fpr = float(np.sum(ae_att & ~y_true_att) / max(np.sum(~y_true_att), 1))

    # Per-attack detection rate via full routed pipeline
    per_attack_pipeline_recall = {}
    for cls in classes:
        if cls == "Benign":
            continue
        m = y_te == cls
        per_attack_pipeline_recall[cls] = round(float(np.mean(pipe_att[m])), 4) if m.any() else 0.0

    cm = confusion_matrix(y_te, te_labels, labels=classes).tolist()
    top_features = [
        {"feature": f, "importance": round(float(imp), 5)}
        for f, imp in clf.feature_importance(12)
    ]

    result = {
        "variant": name,
        "n_active_features": len(active_indices),
        "heldout_flows": int(len(y_te)),
        "classifier_multiclass": {
            "accuracy": round(acc, 4),
            "macro_precision": round(float(mp), 4),
            "macro_recall": round(float(mr), 4),
            "macro_f1": round(float(mf1), 4),
            "weighted_f1": round(float(wf1), 4),
            "binary_roc_auc": round(roc_auc, 4),
            "binary_pr_auc": round(pr_auc, 4),
            "per_class": per_class,
            "confusion_matrix_labels": classes,
            "confusion_matrix": cm,
        },
        "classifier_binary": {
            "precision": round(float(clf_p), 4),
            "recall": round(float(clf_r), 4),
            "f1": round(float(clf_f1), 4),
            "fpr": round(clf_fpr, 4),
        },
        "autoencoder_binary": {
            "precision": round(float(ae_p), 4),
            "recall": round(float(ae_r), 4),
            "f1": round(float(ae_f1), 4),
            "fpr": round(ae_fpr, 4),
        },
        "routed_pipeline_binary": {
            "precision": round(float(pipe_p), 4),
            "recall": round(float(pipe_r), 4),
            "f1": round(float(pipe_f1), 4),
            "fpr": round(pipe_fpr, 4),
            "per_attack_detection_rate": per_attack_pipeline_recall,
            "routing_counts": {str(k): int(v) for k, v in Counter(routes["routes"].tolist()).items()},
        },
        "thresholds": {
            "stat": round(float(stat.threshold), 4),
            "clf_conf": round(float(clf.confidence_threshold), 4),
            "clf_temp": round(float(clf.temperature), 4),
            "ae": round(float(ae.threshold), 4),
        },
        "eval_latency_ms": round(eval_ms, 2),
        "top_features": top_features,
    }

    if save_dir is not None:
        if save_dir.exists():
            shutil.rmtree(save_dir)
        save_dir.mkdir(parents=True, exist_ok=True)
        norm.save(save_dir / "normalizer.pkl")
        stat.save(save_dir / "statistical.pkl")
        clf.save(save_dir / "classifier.pkl")
        ae.save(save_dir / "autoencoder.pt")
        result["_bundle_artifacts"] = {
            "classes": classes,
            "clf": clf,
            "stat": stat,
            "ae": ae,
            "routes": routes,
        }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CyberGuard CPS v4 and run ablation on ICS dataset")
    parser.add_argument(
        "--train-manifest",
        type=Path,
        default=BASE_DIR / "data" / "datasets" / "ics_level_control_v2" / "train" / "manifest.json",
    )
    parser.add_argument(
        "--eval-manifest",
        type=Path,
        default=BASE_DIR / "data" / "datasets" / "ics_level_control_v2" / "eval_heldout" / "manifest.json",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=BASE_DIR / "data" / "datasets" / "ics_level_control_v2" / "caches",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=BASE_DIR / "data" / "models" / "candidates" / "candidate-ics-level-control-v4",
    )
    parser.add_argument("--envelope-margin", type=float, default=0.15)
    args = parser.parse_args()

    t_start = time.perf_counter()

    # 1. Fit PhysicalTwinMonitor strictly on pure Benign captures in train manifest
    train_man = json.loads(args.train_manifest.read_text(encoding="utf-8"))
    benign_dfs = []
    for sc in train_man["scenarios"]:
        if sc["scenario"].startswith(("normal_", "benign_")):
            benign_dfs.append(pd.read_csv(_resolve_path(sc["csv"], args.train_manifest.parent)))
    if not benign_dfs:
        raise RuntimeError(f"No pure benign scenarios found in {args.train_manifest}")
    df_benign_tr = pd.concat(benign_dfs, ignore_index=True)
    twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=args.envelope_margin).fit(
        df_benign_tr[PLANT_COLS].to_numpy(dtype=np.float64),
        feature_names=PLANT_COLS,
    )

    # 2. Extract synchronized 46-feature flows for Train/Cal and Held-Out Test
    X_r1, y_r1, ts_r1, _dicts_r1 = _load_capture_bundle(args.train_manifest, twin)
    X_r2, y_r2, ts_r2, _dicts_r2 = _load_capture_bundle(args.eval_manifest, twin)

    tr_idx, cal_idx = _split_train_cal(
        y_r1,
        ts_r1,
        train_frac=0.72,
        scenarios=[d.get("scenario", "") for d in _dicts_r1],
    )
    X_tr, y_tr, ts_tr = X_r1[tr_idx], y_r1[tr_idx], ts_r1[tr_idx]
    X_cal, y_cal, ts_cal = X_r1[cal_idx], y_r1[cal_idx], ts_r1[cal_idx]

    h_tr = _save_cache(args.cache_dir / "ics_train_v4.npz", X_tr, y_tr, ts_tr)
    h_cal = _save_cache(args.cache_dir / "ics_cal_v4.npz", X_cal, y_cal, ts_cal)
    h_te = _save_cache(args.cache_dir / "ics_heldout_v4.npz", X_r2, y_r2, ts_r2)

    log.info(
        "Dataset splits -> Train=%d %s | Cal=%d %s | HeldOut=%d %s",
        len(y_tr), dict(sorted(Counter(y_tr.tolist()).items())),
        len(y_cal), dict(sorted(Counter(y_cal.tolist()).items())),
        len(y_r2), dict(sorted(Counter(y_r2.tolist()).items())),
    )

    # 3. Define controlled Ablation feature groups on the 46-feature vector
    idx_net32 = list(range(len(FEATURE_NAMES)))  # 0..31
    idx_net_ot44 = list(range(len(FEATURE_NAMES_V4) - 2))  # 0..43 (no physical twin)
    idx_twin2 = [
        FEATURE_NAMES_V4.index("physical_residual_score"),
        FEATURE_NAMES_V4.index("actuation_safety_conflict"),
    ]
    idx_full46 = list(range(len(FEATURE_NAMES_V4)))  # 0..45

    ablation_configs = [
        ("A1_network_32_only", idx_net32, None),
        ("A2_network_ot_44_no_twin", idx_net_ot44, None),
        ("A3_physical_twin_2_only", idx_twin2, None),
        ("A4_full_cyberguard_cps_46", idx_full46, args.out_dir),
    ]

    ablation_results: list[dict] = []
    full_extras: dict = {}
    for vname, active_idx, save_path in ablation_configs:
        res = _train_and_eval_variant(
            vname, active_idx, X_tr, y_tr, X_cal, y_cal, X_r2, y_r2, save_dir=save_path
        )
        if "_bundle_artifacts" in res:
            full_extras = res.pop("_bundle_artifacts")
        ablation_results.append(res)
        log.info(
            "[%s] Acc=%.4f MacroF1=%.4f | BinPipe P=%.4f R=%.4f F1=%.4f FPR=%.4f | PerAttack=%s",
            vname,
            res["classifier_multiclass"]["accuracy"],
            res["classifier_multiclass"]["macro_f1"],
            res["routed_pipeline_binary"]["precision"],
            res["routed_pipeline_binary"]["recall"],
            res["routed_pipeline_binary"]["f1"],
            res["routed_pipeline_binary"]["fpr"],
            res["routed_pipeline_binary"]["per_attack_detection_rate"],
        )

    # 4. Save PhysicalTwinMonitor & signed artifact manifest for the full 46-feature model
    twin.save(args.out_dir / "physical_twin.pkl")
    full_res = ablation_results[-1]
    classes = full_extras["classes"]
    dataset_entries = [
        {"id": "ics_train_v4", "sha256": h_tr},
        {"id": "ics_cal_v4", "sha256": h_cal},
        {"id": "ics_heldout_v4", "sha256": h_te},
    ]
    coverage_contract = {
        "schema_version": COVERAGE_CONTRACT_VERSION,
        "trained_supported_labels": sorted(classes),
        "evaluated_labels": sorted(classes),
        "ood_only_labels": [],
        "unsupported_labels": [],
        "telemetry_profile": "ics-level-control-cps-46features-v4",
    }
    routing_calibration = {
        "known_attack_confidence_threshold": float(full_extras["clf"].confidence_threshold),
        "statistical_anomaly_threshold": float(full_extras["stat"].threshold),
        "autoencoder_error_threshold": float(full_extras["ae"].threshold),
        "calibration_source": "capture-disjoint Run 1 calibration partition (72/28 forward split)",
        "calibration_dataset_hashes": {d["id"]: d["sha256"] for d in dataset_entries},
    }
    ae_full = full_extras["ae"]
    rev = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]
    write_artifact_manifest(
        args.out_dir,
        dataset_entries=dataset_entries,
        metrics={
            "schema_version": "cyberguard-ics-metrics-v4",
            "feature_schema_version": FEATURE_SCHEMA_V4,
            "n_features": len(FEATURE_NAMES_V4),
            "heldout_evaluation": full_res,
            "ablation_summary": [
                {
                    "variant": r["variant"],
                    "n_active_features": r["n_active_features"],
                    "accuracy": r["classifier_multiclass"]["accuracy"],
                    "macro_f1": r["classifier_multiclass"]["macro_f1"],
                    "weighted_f1": r["classifier_multiclass"]["weighted_f1"],
                    "binary_roc_auc": r["classifier_multiclass"]["binary_roc_auc"],
                    "pipeline_f1": r["routed_pipeline_binary"]["f1"],
                    "pipeline_fpr": r["routed_pipeline_binary"]["fpr"],
                    "per_attack_detection_rate": r["routed_pipeline_binary"]["per_attack_detection_rate"],
                }
                for r in ablation_results
            ],
        },
        classes=classes,
        abstention_threshold=float(full_extras["clf"].confidence_threshold),
        code_revision=rev,
        production_approved=False,
        autoencoder_metadata={
            "k": ae_full.k,
            "quantile": ae_full.quantile,
            "architecture": "hybrid_res_ae",
            "hidden_dims": list(ae_full.hidden_dims),
            "n_latent_clusters": int(ae_full.n_latent_clusters),
            "threshold": float(ae_full.threshold),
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
    validate_artifact_bundle(args.out_dir)

    report = {
        "schema_version": "cyberguard-ics-ablation-report-v1",
        "elapsed_s": round(time.perf_counter() - t_start, 2),
        "splits": {
            "train": dict(sorted(Counter(y_tr.tolist()).items())),
            "cal": dict(sorted(Counter(y_cal.tolist()).items())),
            "heldout": dict(sorted(Counter(y_r2.tolist()).items())),
        },
        "ablation_results": ablation_results,
    }
    report_path = args.out_dir / "ablation_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    log.info("Validated bundle & ablation report saved to %s (elapsed=%.1fs)", args.out_dir, report["elapsed_s"])


if __name__ == "__main__":
    main()
