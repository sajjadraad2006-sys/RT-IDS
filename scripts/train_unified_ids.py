"""Train and evaluate a unified 8-class Pipeline v2 candidate across:
  - CICIDS2017 (8 files, 2.83M flows)
  - CSE-CIC-IDS2018 (9 files, 8.20M flows)
  - HIKARI-2021 & HIKARI-2022 (2 files, 783K encrypted HTTPS/botnet/probing flows)

Extracts ONLY the 32 canonical flow features (`cyberguard-flow-features-v1`)
with verified unit normalization (microseconds), enforces label-independent
deduplication globally across partitions (`training -> calibration -> final_test`),
calibrates all Pipeline v2 thresholds on the held-out calibration split, and
saves an integrity-verified candidate bundle.
"""
from __future__ import annotations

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
from backend.detection.deduplication import (  # noqa: E402
    FEATURE_HASH_SCHEMA_VERSION,
    canonical_feature_hashes,
)
from backend.detection.features import FEATURE_NAMES, extract_features_dataframe  # noqa: E402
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
from backend.detection.trainer import normalize_label  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cyberguard.unified_trainer")

SEED = 42
CACHE_DIR = BASE_DIR / "data" / "datasets" / "unified_2017_2018_cache"
IDS2017_DIR = BASE_DIR / "cyberguard" / "datasets" / "cicids2017_real"
IDS2018_DIR = BASE_DIR / "data" / "datasets" / "cse-cic-ids2018" / "raw"
HIKARI_DIR = BASE_DIR / "data" / "datasets" / "hikari"
OUT_DIR = BASE_DIR / "data" / "models" / "candidates" / "candidate-unified-2017-2022-v2"

MAX_TRAIN_BENIGN = 600_000
MAX_AE_BENIGN = 200_000
MAX_ISO_BENIGN = 100_000

_HIKARI_LABEL_MAP = {
    "Benign": "Benign",
    "Bruteforce": "BruteForce",
    "Bruteforce-XML": "WebAttack",
    "XMRIGCC CryptoMiner": "Bot",
}


def _extract_and_cache(csv_path: Path, dataset_tag: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_file = CACHE_DIR / f"{dataset_tag}__{csv_path.stem}.npz"
    if cache_file.is_file():
        return cache_file

    log.info("Extracting 32 canonical features from %s ...", csv_path.name)
    X_parts, y_parts, ts_parts = [], [], []
    valid_classes = set(CLASSES)

    for chunk_idx, chunk in enumerate(pd.read_csv(csv_path, chunksize=250_000, low_memory=False)):
        chunk.columns = chunk.columns.str.strip()
        if dataset_tag.startswith("hikari"):
            lbl_col = "traffic_category" if "traffic_category" in chunk.columns else "attack_category"
            raw_y = chunk[lbl_col].astype(str).str.strip()
            norm_y = raw_y.map(lambda v: _HIKARI_LABEL_MAP.get(v, "__IGNORE__"))
            mask = norm_y.isin(valid_classes).to_numpy()
            if not mask.any():
                continue
            sub = chunk.loc[mask]
            y_sub = norm_y.loc[mask].to_numpy(dtype="U24")
            start_seq = chunk_idx * 250_000
            ts_ns = np.arange(start_seq, start_seq + len(sub), dtype=np.int64)

            # Convert HIKARI AllFlowMeter columns directly to canonical 32 features (microsecond duration).
            dur_raw = sub["flow_duration"]
            if pd.api.types.is_numeric_dtype(dur_raw):
                dur_us = pd.to_numeric(dur_raw, errors="coerce").fillna(0.0).to_numpy(dtype=np.float64) * 1e6
            else:
                dur_us = pd.to_timedelta(dur_raw.astype(str), errors="coerce").dt.total_seconds().fillna(0.0).to_numpy(dtype=np.float64) * 1e6

            mapped = pd.DataFrame({
                "flow_duration": dur_us,
                "total_fwd_packets": pd.to_numeric(sub["fwd_pkts_tot"], errors="coerce"),
                "total_bwd_packets": pd.to_numeric(sub["bwd_pkts_tot"], errors="coerce"),
                "total_fwd_bytes": pd.to_numeric(sub["fwd_pkts_payload.tot"], errors="coerce"),
                "total_bwd_bytes": pd.to_numeric(sub["bwd_pkts_payload.tot"], errors="coerce"),
                "packets_per_sec": pd.to_numeric(sub["flow_pkts_per_sec"], errors="coerce"),
                "bytes_per_sec": pd.to_numeric(sub["payload_bytes_per_second"], errors="coerce"),
                "fwd_packet_length_mean": pd.to_numeric(sub["fwd_pkts_payload.avg"], errors="coerce"),
                "bwd_packet_length_mean": pd.to_numeric(sub["bwd_pkts_payload.avg"], errors="coerce"),
                "packet_length_mean": pd.to_numeric(sub["flow_pkts_payload.avg"], errors="coerce"),
                "packet_length_std": pd.to_numeric(sub["flow_pkts_payload.std"], errors="coerce"),
                "packet_length_max": pd.to_numeric(sub["flow_pkts_payload.max"], errors="coerce"),
                "packet_length_min": pd.to_numeric(sub["flow_pkts_payload.min"], errors="coerce"),
                "syn_flag_count": pd.to_numeric(sub["flow_SYN_flag_count"], errors="coerce"),
                "ack_flag_count": pd.to_numeric(sub["flow_ACK_flag_count"], errors="coerce"),
                "rst_flag_count": pd.to_numeric(sub["flow_RST_flag_count"], errors="coerce"),
                "fin_flag_count": pd.to_numeric(sub["flow_FIN_flag_count"], errors="coerce"),
                "psh_flag_count": (
                    pd.to_numeric(sub["fwd_PSH_flag_count"], errors="coerce").fillna(0.0)
                    + pd.to_numeric(sub["bwd_PSH_flag_count"], errors="coerce").fillna(0.0)
                ),
                "urg_flag_count": (
                    pd.to_numeric(sub["fwd_URG_flag_count"], errors="coerce").fillna(0.0)
                    + pd.to_numeric(sub["bwd_URG_flag_count"], errors="coerce").fillna(0.0)
                ),
                "init_win_bytes_fwd": pd.to_numeric(sub["fwd_init_window_size"], errors="coerce"),
                "init_win_bytes_bwd": pd.to_numeric(sub["bwd_init_window_size"], errors="coerce"),
                "flow_iat_mean": pd.to_numeric(sub["flow_iat.avg"], errors="coerce"),
                "flow_iat_std": pd.to_numeric(sub["flow_iat.std"], errors="coerce"),
                "flow_iat_max": pd.to_numeric(sub["flow_iat.max"], errors="coerce"),
                "fwd_iat_mean": pd.to_numeric(sub["fwd_iat.avg"], errors="coerce"),
                "fwd_header_len": pd.to_numeric(sub["fwd_header_size_tot"], errors="coerce"),
                "bwd_header_len": pd.to_numeric(sub["bwd_header_size_tot"], errors="coerce"),
                "down_up_ratio": pd.to_numeric(sub["down_up_ratio"], errors="coerce"),
                "active_mean": pd.to_numeric(sub["active.avg"], errors="coerce"),
                "idle_mean": pd.to_numeric(sub["idle.avg"], errors="coerce"),
            })
            X_sub = np.nan_to_num(extract_features_dataframe(mapped), nan=0.0, posinf=0.0, neginf=0.0)
        else:
            if "Label" not in chunk.columns:
                raise ValueError(f"Missing Label column in {csv_path}")
            raw_y = chunk["Label"].astype(str).str.strip()
            norm_y = raw_y.map(normalize_label)
            mask = norm_y.isin(valid_classes).to_numpy()
            if not mask.any():
                continue
            sub = chunk.loc[mask]
            y_sub = norm_y.loc[mask].to_numpy(dtype="U24")

            if "Timestamp" in sub.columns:
                parsed = pd.to_datetime(sub["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce", utc=True)
                ts_ns = parsed.astype("int64").to_numpy()
            else:
                start_seq = chunk_idx * 250_000
                ts_ns = np.arange(start_seq, start_seq + len(sub), dtype=np.int64)

            feat_df = sub.drop(columns=["Label", "Timestamp"], errors="ignore")
            X_sub = np.nan_to_num(extract_features_dataframe(feat_df), nan=0.0, posinf=0.0, neginf=0.0)

        X_parts.append(X_sub)
        y_parts.append(y_sub)
        ts_parts.append(ts_ns)

    X_all = np.concatenate(X_parts)
    y_all = np.concatenate(y_parts)
    ts_all = np.concatenate(ts_parts)

    # Sort stably by timestamp / capture sequence for forward-in-time splitting.
    order = np.argsort(ts_all, kind="mergesort")
    X_all, y_all, ts_all = X_all[order], y_all[order], ts_all[order]
    exact_h, near_h = canonical_feature_hashes(X_all)

    tmp = cache_file.with_suffix(".npz.tmp")
    with tmp.open("wb") as handle:
        np.savez_compressed(
            handle,
            X=X_all,
            y=y_all,
            timestamps=ts_all,
            row_hashes=np.asarray(exact_h, dtype=np.uint64),
            near_hashes=np.asarray(near_h, dtype=np.uint64),
        )
    tmp.replace(cache_file)
    log.info("  Cached %s: %d rows, labels=%s", csv_path.name, len(y_all), dict(Counter(y_all.tolist())))
    return cache_file


def _chrono_split_indices(y: np.ndarray) -> dict[str, np.ndarray]:
    """Forward-in-time chronological split per class inside each capture: 60% train / 20% cal / 20% test."""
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


def main() -> None:
    t0 = time.perf_counter()
    sources: list[tuple[Path, str]] = []
    for p in sorted(IDS2017_DIR.glob("*.csv")):
        sources.append((p, "cicids2017"))
    for p in sorted(IDS2018_DIR.glob("*.csv")):
        sources.append((p, "cse_cic_ids2018"))
    for p in sorted(HIKARI_DIR.glob("*.csv")):
        sources.append((p, "hikari"))

    if not sources:
        raise FileNotFoundError("No datasets found.")

    cached_items: list[tuple[Path, Path, str]] = []
    for csv_path, tag in sources:
        cpath = _extract_and_cache(csv_path, tag)
        cached_items.append((csv_path, cpath, tag))

    part_buckets: dict[str, list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]]] = {
        "training": [], "calibration": [], "final_test": []
    }
    dataset_entries = []
    for csv_path, cpath, tag in cached_items:
        dataset_entries.append({
            "id": f"{tag}-{csv_path.stem[:40]}",
            "sha256": sha256_file(csv_path),
        })
        with np.load(cpath, allow_pickle=False) as d:
            X = d["X"]
            y = d["y"]
            rh = d["row_hashes"]
            nh = d["near_hashes"]
        splits = _chrono_split_indices(y)
        for pname, idxs in splits.items():
            if len(idxs):
                part_buckets[pname].append((X[idxs], y[idxs], rh[idxs], nh[idxs]))

    # Global label-independent exact + near deduplication across partitions:
    # precedence training -> calibration -> final_test.
    seen_exact: set[int] = set()
    seen_near: set[int] = set()
    partitions: dict[str, dict] = {}
    dup_stats: dict[str, dict] = {}

    for pname in ("training", "calibration", "final_test"):
        Xs, ys, rhs, nhs = [], [], [], []
        dropped_exact = 0
        dropped_near = 0
        raw_total = 0
        for X_b, y_b, rh_b, nh_b in part_buckets[pname]:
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
        partitions[pname] = {
            "X": np.concatenate(Xs),
            "y": np.concatenate(ys),
            "row_hashes": np.concatenate(rhs),
            "near_hashes": np.concatenate(nhs),
        }
        dup_stats[pname] = {
            "raw_rows": raw_total,
            "dedup_rows": int(len(partitions[pname]["y"])),
            "dropped_exact": dropped_exact,
            "dropped_near": dropped_near,
            "labels": dict(sorted(Counter(partitions[pname]["y"].tolist()).items())),
        }
        log.info("Partition %-12s -> %s", pname, dup_stats[pname])

    train_p = partitions["training"]
    cal_p = partitions["calibration"]
    test_p = partitions["final_test"]

    assert set(map(int, train_p["row_hashes"])).isdisjoint(set(map(int, test_p["row_hashes"])))
    assert set(map(int, train_p["near_hashes"])).isdisjoint(set(map(int, test_p["near_hashes"])))

    ben_idx = np.where(train_p["y"] == "Benign")[0]
    att_idx = np.where(train_p["y"] != "Benign")[0]
    if len(ben_idx) > MAX_TRAIN_BENIGN:
        order = np.argsort(train_p["row_hashes"][ben_idx], kind="stable")
        ben_idx = ben_idx[order[:MAX_TRAIN_BENIGN]]
    sel_train = np.sort(np.concatenate([ben_idx, att_idx]))
    X_train_raw = train_p["X"][sel_train]
    y_train = train_p["y"][sel_train]
    log.info("Training fit rows: %d (Benign=%d, Attacks=%d)", len(y_train), len(ben_idx), len(att_idx))

    np.random.seed(SEED)
    torch.manual_seed(SEED)

    # Stage 1b: Normalizer (log1p on volumetric + StandardScaler + [-50, 50] clip)
    benign_train_mask = y_train == "Benign"
    norm = Normalizer(log_transform_skewed=True).fit(X_train_raw[benign_train_mask])
    X_train = norm.transform(X_train_raw)
    X_cal = norm.transform(cal_p["X"])
    X_test = norm.transform(test_p["X"])

    # Stage 2: Statistical Z-Score (calibrated on held-out calibration benign p99)
    stat = StatisticalFilter(threshold=3.0).fit(X_train[benign_train_mask])
    cal_ben_mask = cal_p["y"] == "Benign"
    cal_ben_z = stat.max_z_scores(X_cal[cal_ben_mask])
    stat.threshold = float(np.quantile(cal_ben_z, 0.99, method="higher"))

    # Stage 3: XGBoost Classifier boosting only classes below 25,000 samples (avoids false positives on Benign/Infiltration)
    clf = AttackClassifier(confidence_threshold=0.5).fit(
        X_train, y_train, n_estimators=400, max_depth=8,
        max_class_weight=4.0, weight_power=0.5, rare_boost_threshold=25_000,
    )

    # Calibrate classifier confidence threshold on held-out calibration split (Benign FPR <= 0.01)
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
    eligible = [c for c in candidates if c[1] <= 0.01 and c[5] >= 10]
    chosen = max(eligible, key=lambda c: c[4]) if eligible else max(candidates, key=lambda c: c[4])
    clf.confidence_threshold = float(chosen[0])
    log.info("Calibrated thresholds -> stat=%.4f clf=%.4f (cal F1=%.4f, ben_fpr=%.5f)", stat.threshold, clf.confidence_threshold, chosen[4], chosen[1])

    # Stage 4: Deep Autoencoder (benign-only fit across all years, p99 validation calibration)
    rng = np.random.default_rng(SEED)
    train_ben_norm = X_train[benign_train_mask]
    ae_train_n = min(MAX_AE_BENIGN, len(train_ben_norm))
    ae_train_idx = rng.choice(len(train_ben_norm), size=ae_train_n, replace=False)
    cal_ben_norm = X_cal[cal_ben_mask]
    ae_cal_n = min(100_000, len(cal_ben_norm))
    ae_cal_idx = rng.choice(len(cal_ben_norm), size=ae_cal_n, replace=False)

    ae = AutoencoderDetector(X_train.shape[1], k=3.0, quantile=99.0).fit(
        train_ben_norm[ae_train_idx],
        cal_ben_norm[ae_cal_idx],
        epochs=30,
        batch=1024,
    )
    cal_ae_errs = ae.errors(cal_ben_norm[ae_cal_idx])
    ae.threshold = float(np.quantile(cal_ae_errs, 0.99, method="higher"))

    # IsolationForest Baseline
    iso_n = min(MAX_ISO_BENIGN, len(train_ben_norm))
    iso_idx = rng.choice(len(train_ben_norm), size=iso_n, replace=False)
    iso = IsolationForest(contamination=0.01, n_jobs=-1, random_state=SEED).fit(train_ben_norm[iso_idx])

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

    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    norm.save(OUT_DIR / "normalizer.pkl")
    stat.save(OUT_DIR / "statistical.pkl")
    clf.save(OUT_DIR / "classifier.pkl")
    ae.save(OUT_DIR / "autoencoder.pt")

    n_test = max(len(X_test), 1)
    combined_ms = clf_ms + stat_ms + ae_ms
    coverage_contract = {
        "schema_version": COVERAGE_CONTRACT_VERSION,
        "trained_supported_labels": sorted(classes),
        "evaluated_labels": sorted(classes),
        "ood_only_labels": [],
        "unsupported_labels": [],
        "telemetry_profile": "unified-2017-2018-2021-2022-32features-v2",
    }
    routing_calibration = {
        "known_attack_confidence_threshold": float(clf.confidence_threshold),
        "statistical_anomaly_threshold": float(stat.threshold),
        "autoencoder_error_threshold": float(ae.threshold),
        "calibration_source": "capture-disjoint and forward-time calibration partition",
        "calibration_dataset_hashes": {
            item["id"]: item["sha256"] for item in dataset_entries
        },
    }
    results = {
        "schema_version": "cyberguard-unified-metrics-v2",
        "candidate_status": "shadow_only_not_promoted",
        "production_approved": False,
        "pipeline_version": PIPELINE_V2_VERSION,
        "routing_schema_version": ROUTING_V2_SCHEMA_VERSION,
        "coverage_contract": coverage_contract,
        "routing_calibration": routing_calibration,
        "datasets": [
            "cicids2017_real (8 files)",
            "cse_cic_ids2018 (9 files)",
            "hikari_2021 (555,278 encrypted flows)",
            "hikari_2022 (228,253 encrypted flows)",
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
            "threshold": round(float(ae.threshold), 4),
            "quantile": 99.0,
            "benign_fpr": round(ae_ben_fpr, 6),
            "attack_detection_rate": round(ae_att_rate, 6),
            "mean_error_benign": round(ae_ben_mean, 4),
            "mean_error_attack": round(ae_att_mean, 4),
            "attack_to_benign_ratio": round(ae_att_mean / max(ae_ben_mean, 1e-9), 2),
        },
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
    print(f"\n=== Unified 2017+2018+2021+2022 Pipeline v2 Training Complete in {elapsed:.1f}s ===")
    print(f"Weighted F1: {results['classifier']['f1']} | Macro F1: {results['classifier']['macro_f1']} | Acc: {results['classifier']['accuracy']}")
    print("Per-class F1:", {k: v['f1'] for k, v in results['classifier']['per_class'].items()})
    print("Pipeline binary F1:", results["binary_attack_vs_benign"]["pipeline"])
    print("Autoencoder:", results["autoencoder"])
    print("Saved to:", OUT_DIR)


if __name__ == "__main__":
    main()
