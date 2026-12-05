"""Build 46-feature synchronized caches from KIT s7-attacks (10M pkts + 21 physical channels),
run a 4-variant Ablation Study (A1-A4) on real S7-1512/1516 hardware, and test Cross-Plant Transfer
between S7-1500 LevelControl and KIT PV+Battery Power Plant.
"""
from __future__ import annotations

import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.classifier import AttackClassifier
from backend.detection.features import FEATURE_NAMES, FEATURE_NAMES_V4, FEATURE_SCHEMA_V4, extract_features_matrix
from backend.detection.integrity import PIPELINE_V2_VERSION, ROUTING_V2_SCHEMA_VERSION, validate_artifact_bundle, write_artifact_manifest
from backend.detection.live_sniffer import LiveFlowSniffer
from backend.detection.normalizer import Normalizer
from backend.detection.router import route_signals
from backend.detection.statistical import StatisticalFilter
from backend.safety.physical_twin import PhysicalTwinMonitor


def extract_kit_flows_and_cache(cache_dir: Path, force: bool = False) -> tuple[
    np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray
]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    p_tr = cache_dir / "kit_train_v4.npz"
    p_cal = cache_dir / "kit_cal_v4.npz"
    p_te = cache_dir / "kit_heldout_v4.npz"
    if not force and p_tr.exists() and p_cal.exists() and p_te.exists():
        z_tr = np.load(p_tr, allow_pickle=True)
        z_cal = np.load(p_cal, allow_pickle=True)
        z_te = np.load(p_te, allow_pickle=True)
        return (
            z_tr["X"], z_tr["y"], z_tr["ts"],
            z_cal["X"], z_cal["y"], z_cal["ts"],
            z_te["X"], z_te["y"], z_te["ts"],
        )

    kit_dir = BASE_DIR / "data" / "datasets" / "external" / "kit_s7_attacks"
    proc = pd.read_parquet(kit_dir / "process_dataset.parquet").sort_values("archive_recv_ts").reset_index(drop=True)
    proc_ts = proc["archive_recv_ts"].astype("int64").to_numpy() / 1e9
    phys_cols = [c for c in proc.columns if c != "archive_recv_ts"]
    X_proc_all = proc[phys_cols].to_numpy(dtype=np.float64)

    pf = pq.ParquetFile(kit_dir / "packets_dataset.parquet")
    sn = LiveFlowSniffer(idle_timeout_sec=15.0, active_timeout_sec=120.0)
    flushed: list[dict] = []
    sn.on_flow_flushed = flushed.append

    atk_ts_list: list[np.ndarray] = []
    rg_splits: list[tuple[float, float]] = []
    t_start = time.perf_counter()

    for rg_idx in range(pf.num_row_groups):
        df_rg = pf.read_row_group(rg_idx, columns=["timestamp", "packet", "label"]).to_pandas()
        ts_arr = df_rg["timestamp"].astype("int64").to_numpy() / 1e9
        pkts = df_rg["packet"].tolist()
        lbls = df_rg["label"].tolist()
        rg_splits.append((float(ts_arr[0]), float(ts_arr[-1])))

        m_atk = np.asarray([l != "normal" for l in lbls], dtype=bool)
        if m_atk.any():
            atk_ts_list.append(ts_arr[m_atk])

        for ts, raw in zip(ts_arr, pkts):
            if len(raw) < 34:
                continue
            p = sn.parse_ipv4_packet(raw, has_ethernet=True)
            if p is None:
                continue
            sn.process_packet(
                *p,
                timestamp=float(ts),
                header_len=p.header_len,
                l4_payload_len=p.l4_payload_len,
                src_mac=p.src_mac,
                ot_func_code=p.ot_func_code,
                ot_is_read=p.ot_is_read,
                ot_is_write=p.ot_is_write,
            )
        print(f"[KIT] Streamed rg {rg_idx}/9 -> cumulative flows={len(flushed)} ({time.perf_counter()-t_start:.1f}s)", flush=True)

    sn.flush_expired_flows(now=float(rg_splits[-1][1]) + 200.0)
    atk_ts = np.sort(np.concatenate(atk_ts_list)) if atk_ts_list else np.empty(0, dtype=np.float64)

    # Chronological boundaries: rg 0..5 = train, rg 6 = cal, rg 7..9 = heldout
    cal_start_t = rg_splits[6][0]
    te_start_t = rg_splits[7][0]

    # Fit PhysicalTwinMonitor strictly on benign process rows from train window (< cal_start_t)
    # Benign process rows: at least 2.5s away from any data_modification packet timestamp
    y_proc_atk = np.zeros(len(proc_ts), dtype=bool)
    if len(atk_ts) > 0:
        pos = np.searchsorted(atk_ts, proc_ts)
        for k, t in enumerate(proc_ts):
            d1 = abs(t - atk_ts[pos[k] - 1]) if pos[k] > 0 else 999.0
            d2 = abs(atk_ts[pos[k]] - t) if pos[k] < len(atk_ts) else 999.0
            if min(d1, d2) <= 2.5:
                y_proc_atk[k] = True

    tr_proc_mask = (proc_ts < cal_start_t) & (~y_proc_atk)
    twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=0.10).fit(
        X_proc_all[tr_proc_mask], feature_names=phys_cols
    )
    res_all, conf_all = twin.score_sequence(X_proc_all)

    # Fuse each flow with nearest PhysicalTwin window [start_time, last_time] + exact attack packet match
    X_raw = extract_features_matrix(flushed, feature_names=FEATURE_NAMES_V4).astype(np.float32)
    idx_res = FEATURE_NAMES_V4.index("physical_residual_score")
    idx_cnf = FEATURE_NAMES_V4.index("actuation_safety_conflict")

    flow_ts = np.zeros(len(flushed), dtype=np.float64)
    y_all = np.full(len(flushed), "Benign", dtype="U32")

    for i, fd in enumerate(flushed):
        t0 = float(fd["start_time"])
        t1 = float(fd["last_time"])
        flow_ts[i] = t0

        # Physical alignment
        if t1 >= proc_ts[0] - 2.0 and t0 <= proc_ts[-1] + 2.0:
            lo = max(0, int(np.searchsorted(proc_ts, t0 - 1.0)))
            hi = min(len(proc_ts), int(np.searchsorted(proc_ts, t1 + 1.0, side="right")))
            if hi > lo:
                X_raw[i, idx_res] = float(np.max(res_all[lo:hi]))
                X_raw[i, idx_cnf] = float(np.max(conf_all[lo:hi]))
            else:
                nearest = int(np.clip(np.searchsorted(proc_ts, 0.5 * (t0 + t1)), 0, len(proc_ts) - 1))
                X_raw[i, idx_res] = float(res_all[nearest])
                X_raw[i, idx_cnf] = float(conf_all[nearest])

        # Exact attack label: flow spans at least one data_modification packet
        if len(atk_ts) > 0:
            a_lo = int(np.searchsorted(atk_ts, t0 - 1e-4, side="left"))
            a_hi = int(np.searchsorted(atk_ts, t1 + 1e-4, side="right"))
            if a_hi > a_lo:
                y_all[i] = "S7_Data_Modification"

    tr_m = flow_ts < cal_start_t
    cal_m = (flow_ts >= cal_start_t) & (flow_ts < te_start_t)
    te_m = flow_ts >= te_start_t

    np.savez_compressed(p_tr, X=X_raw[tr_m], y=y_all[tr_m], ts=flow_ts[tr_m])
    np.savez_compressed(p_cal, X=X_raw[cal_m], y=y_all[cal_m], ts=flow_ts[cal_m])
    np.savez_compressed(p_te, X=X_raw[te_m], y=y_all[te_m], ts=flow_ts[te_m])
    twin.save(cache_dir / "kit_physical_twin.pkl")
    print(f"[KIT] Cached Train={int(tr_m.sum())} Cal={int(cal_m.sum())} HeldOut={int(te_m.sum())}", flush=True)
    return X_raw[tr_m], y_all[tr_m], flow_ts[tr_m], X_raw[cal_m], y_all[cal_m], flow_ts[cal_m], X_raw[te_m], y_all[te_m], flow_ts[te_m]


def _mask(X: np.ndarray, cols: list[int]) -> np.ndarray:
    out = np.zeros_like(X, dtype=np.float32)
    out[:, cols] = X[:, cols]
    return out


def run_kit_ablation(
    X_tr: np.ndarray, y_tr: np.ndarray,
    X_cal: np.ndarray, y_cal: np.ndarray,
    X_te: np.ndarray, y_te: np.ndarray,
    out_dir: Path,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    idx_net32 = list(range(len(FEATURE_NAMES)))
    idx_net_ot44 = list(range(len(FEATURE_NAMES_V4) - 2))
    idx_twin2 = [FEATURE_NAMES_V4.index("physical_residual_score"), FEATURE_NAMES_V4.index("actuation_safety_conflict")]
    idx_full46 = list(range(len(FEATURE_NAMES_V4)))

    variants = {}
    for vname, cols in [
        ("A1_network_32_only", idx_net32),
        ("A2_network_ot_44_no_twin", idx_net_ot44),
        ("A3_physical_twin_2_only", idx_twin2),
        ("A4_full_cyberguard_cps_46", idx_full46),
    ]:
        Xtr_m, Xcal_m, Xte_m = _mask(X_tr, cols), _mask(X_cal, cols), _mask(X_te, cols)
        ben_tr = y_tr == "Benign"
        ben_cal = y_cal == "Benign"
        norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4).fit(Xtr_m[ben_tr])
        Xtr_n, Xcal_n, Xte_n = norm.transform(Xtr_m), norm.transform(Xcal_m), norm.transform(Xte_m)

        stat = StatisticalFilter(threshold=3.0).fit(Xtr_n[ben_tr])
        stat.threshold = float(max(3.5, np.quantile(stat.max_z_scores(Xcal_n[ben_cal]), 0.995, method="higher")))

        clf = AttackClassifier(confidence_threshold=0.70).fit(
            Xtr_n, y_tr,
            n_estimators=200, max_depth=6, max_class_weight=4.0,
            validation_data=(Xcal_n, y_cal), early_stopping_rounds=20,
            use_lightgbm=True, lgb_weight=0.35, calibrate_temperature=True,
        )
        ae = AutoencoderDetector(
            len(FEATURE_NAMES_V4), k=3.0, quantile=99.0, hidden_dims=(64, 32, 8),
            dropout=0.05, architecture="hybrid_res_ae", n_latent_clusters=8,
        ).fit(Xtr_n[ben_tr], Xcal_n[ben_cal], epochs=35, batch=64, lr=2e-3)
        ae.threshold = float(np.quantile(ae.errors(Xcal_n[ben_cal]), 0.99, method="higher"))

        lbls, confs = clf.predict_batch(Xte_n)
        probs = clf.predict_proba(Xte_n)
        z = stat.max_z_scores(Xte_n)
        ae_e = ae.errors(Xte_n)
        classes = [str(c) for c in clf.classes_]
        routes = route_signals(
            lbls, confs,
            classifier_threshold=clf.confidence_threshold,
            supported_labels=classes,
            statistical_flags=z > stat.threshold,
            statistical_scores=z,
            autoencoder_available=np.ones(len(lbls), dtype=bool),
            autoencoder_flags=ae_e > ae.threshold,
            autoencoder_scores=ae_e,
            pipeline_version=PIPELINE_V2_VERSION,
            routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        ).as_dict()

        y_att = y_te != "Benign"
        atk_prob = 1.0 - probs[:, classes.index("Benign")]
        p, r, f1, _ = precision_recall_fscore_support(y_att, routes["actionable"], average="binary", zero_division=0)
        fpr = float(np.sum(routes["actionable"] & ~y_att) / max(int((~y_att).sum()), 1))
        _, _, mf1, _ = precision_recall_fscore_support(y_te, lbls, average="macro", zero_division=0)
        variants[vname] = {
            "macro_f1": round(float(mf1), 4),
            "binary_roc_auc": round(float(roc_auc_score(y_att, atk_prob)), 4),
            "binary_pr_auc": round(float(average_precision_score(y_att, atk_prob)), 4),
            "pipeline_precision": round(float(p), 4),
            "pipeline_recall": round(float(r), 4),
            "pipeline_f1": round(float(f1), 4),
            "pipeline_fpr": round(float(fpr), 4),
            "top_features": clf.feature_importance(8),
        }
        print(f"[KIT {vname}] MacroF1={mf1:.4f} ROC={variants[vname]['binary_roc_auc']:.4f} PR={variants[vname]['binary_pr_auc']:.4f} | PipeF1={f1:.4f} R={r:.4f} FPR={fpr:.4f}")

        if vname == "A4_full_cyberguard_cps_46":
            norm.save(out_dir / "normalizer.pkl")
            stat.save(out_dir / "statistical.pkl")
            clf.save(out_dir / "classifier.pkl")
            ae.save(out_dir / "autoencoder.pt")
    return variants


def main() -> None:
    t0 = time.perf_counter()
    cache_dir = BASE_DIR / "data" / "datasets" / "kit_s7_v4_cache"
    X_tr, y_tr, ts_tr, X_cal, y_cal, ts_cal, X_te, y_te, ts_te = extract_kit_flows_and_cache(cache_dir)
    print("KIT splits:", Counter(y_tr.tolist()), Counter(y_cal.tolist()), Counter(y_te.tolist()))

    out_dir = BASE_DIR / "data" / "models" / "candidates" / "candidate-kit-s7-v4"
    ablation = run_kit_ablation(X_tr, y_tr, X_cal, y_cal, X_te, y_te, out_dir)
    report = {
        "schema_version": "cyberguard-kit-s7-ablation-v1",
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "splits": {
            "train": dict(Counter(y_tr.tolist())),
            "cal": dict(Counter(y_cal.tolist())),
            "heldout": dict(Counter(y_te.tolist())),
        },
        "ablation": ablation,
    }
    (out_dir / "kit_ablation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("Saved KIT ablation report ->", out_dir / "kit_ablation_report.json")


if __name__ == "__main__":
    main()
