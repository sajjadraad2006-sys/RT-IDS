"""Multi-Plant Universal ICS v5 Trainer & Leave-One-Plant-Out (LOPO) Evaluator.

Trains ``candidate-universal-ics-v5`` across Plant A (LevelControl), Plant B
(Pick & Place), Plant D (Automated Warehouse), KIT-S7, QUT S7comm, Lemay Modbus,
CIC Modbus 2023, Edge-IIoTset, and IT/IoT using the exact 46-feature
(``FEATURE_NAMES_V4``) schema with ZERO train->cal->test leakage.

Key v5 improvements over v4-plus:
1. Multi-plant S7 coverage (Plant A + Plant B + Plant D) with capture-disjoint
   splits on Plant D (extended train/cal vs original held-out test).
2. Rebalanced IT/IoT vs ICS sampling so periodic ICS polling (e.g., 4SICS,
   Siemens S7-1200/1511) is not misclassified as IT ``Bot`` traffic.
3. Domain-balanced Benign distribution for ``StatisticalFilter`` and
   ``AutoencoderDetector`` so unseen S7 benign flows do not trigger high AE FPR.
4. Twin-neutralized (``X[:, 44:46] = 0``) S7 augmentation so the model works both
   with ``LivePhysicalTwinBridge`` attached and in network-only zero-shot mode.
5. Explicit Leave-One-Plant-Out (LOPO-D and LOPO-B) + Zero-Shot + Benign-Only
   Site-Local Calibration benchmarks.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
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
from backend.safety.physical_twin import PhysicalTwinMonitor
from scripts.collect_plant_d_warehouse import PLANT_D_TWIN_COLS
from scripts.train_universal_v4_plus import (
    CACHE_DIR,
    CLASSES_V4,
    _cap_sample,
    _chronological_split,
    _load_split_npz,
    _safe_extract_pcap,
    _save_split_npz,
    build_cic_modbus_cache,
    build_edge_iiotset_cache,
    build_lemay_cache,
    build_qut_s7comm_cache,
    evaluate_domain,
    evaluate_wustl_iiot_2021,
    load_it_iot_disjoint,
)

OUT_DIR = REPO_ROOT / "data" / "models" / "candidates" / "candidate-universal-ics-v5"
PLANT_D_TWIN_SAFE_COLS = [
    "fsm_state",
    "lift_dwell_ms",
    "at_load",
    "at_unload",
    "at_middle",
    "moving_x",
    "moving_z",
    "cmd_entry_conv",
    "cmd_load_conv",
    "cmd_forks_left",
    "cmd_forks_right",
    "cmd_lift",
    "cmd_unload_conv",
    "cmd_exit_conv",
]
PLANT_B_TWIN_COLS = [
    "step",
    "cycle_elapsed_ms",
    "min_wait_ms",
    "cmd_entry_conv",
    "cmd_exit_conv",
    "cmd_move_x",
    "cmd_move_z",
    "cmd_grab",
]


def _extract_plant_scenarios(
    scenarios: list[dict],
    twin: PhysicalTwinMonitor,
    twin_cols: list[str],
) -> Tuple[np.ndarray, np.ndarray]:
    Xs, ys = [], []
    for sc in scenarios:
        p = Path(sc["pcap"])
        df = pd.read_csv(sc["csv"])
        X, ts_ns, flows, _ = extract_pcap_flows(
            p, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(X) == 0:
            continue
        res_scores, conf_scores = twin.score_sequence(df[twin_cols].to_numpy(dtype=np.float64))
        conf_scores = np.maximum(conf_scores, (df["safety_conflict"].to_numpy(dtype=np.float32) > 0).astype(np.float32))
        t_flow = ts_ns.astype(np.float64) / 1e9
        ts_csv = df["timestamp_epoch"].to_numpy(dtype=np.float64)
        idx = np.clip(np.searchsorted(ts_csv, t_flow), 0, len(df) - 1)
        X[:, 44] = res_scores[idx]
        X[:, 45] = np.maximum(X[:, 45], conf_scores[idx])

        y = np.full(len(X), "Benign", dtype=object)
        a_s = sc.get("attack_start_epoch")
        a_e = sc.get("attack_end_epoch")
        lbl = sc.get("attack_label", "Benign")
        if a_s is not None and a_e is not None:
            mask = (t_flow >= float(a_s)) & (t_flow <= float(a_e))
            if sc["name"] == "attack_query_flood_portscan":
                is_102 = np.array([f.get("dst_port") == 102 or f.get("src_port") == 102 for f in flows])
                y[mask & is_102] = "Query_Rate_Flood"
                y[mask & (~is_102)] = "PortScan"
            else:
                y[mask] = lbl
        Xs.append(X)
        ys.append(y)
    if not Xs:
        return np.zeros((0, len(FEATURE_NAMES_V4)), dtype=np.float32), np.array([], dtype=object)
    return np.vstack(Xs).astype(np.float32), np.concatenate(ys).astype(object)


def build_plant_b_cache(force: bool = True):
    cache_path = CACHE_DIR / "plant_b_v4.npz"
    if cache_path.exists() and not force:
        return _load_split_npz(cache_path)

    pb_dir = REPO_ROOT / "data" / "datasets" / "ics_plant_b_pickplace"
    ben_df = pd.read_csv(pb_dir / "benign_pickplace_normal.csv")
    twin = PhysicalTwinMonitor()
    twin.fit(ben_df[PLANT_B_TWIN_COLS].to_numpy(dtype=np.float64), feature_names=PLANT_B_TWIN_COLS)

    scenarios = json.loads((pb_dir / "manifest.json").read_text(encoding="utf-8"))
    X_tr_l, y_tr_l, X_cal_l, y_cal_l, X_te_l, y_te_l = [], [], [], [], [], []
    for sc in scenarios:
        X, y = _extract_plant_scenarios([sc], twin, PLANT_B_TWIN_COLS)
        if len(X) < 3:
            continue
        ben_m = y == "Benign"
        att_m = ~ben_m
        for sub_m in (ben_m, att_m):
            if not sub_m.any():
                continue
            (xtr, ytr), (xca, yca), (xte, yte) = _chronological_split(X[sub_m], y[sub_m], 0.60, 0.15)
            X_tr_l.append(xtr); y_tr_l.append(ytr)
            X_cal_l.append(xca); y_cal_l.append(yca)
            X_te_l.append(xte); y_te_l.append(yte)

    tr = (np.vstack(X_tr_l), np.concatenate(y_tr_l))
    cal = (np.vstack(X_cal_l), np.concatenate(y_cal_l))
    te = (np.vstack(X_te_l), np.concatenate(y_te_l))
    _save_split_npz(cache_path, tr, cal, te)
    print(f"[Plant-B] Cached -> tr={len(tr[0])}, cal={len(cal[0])}, te={len(te[0])}")
    return tr, cal, te


def build_plant_d_cache(force: bool = True):
    """Capture-disjoint splits for Plant D (extended train/cal vs original+heldout test)."""
    cache_path = CACHE_DIR / "plant_d_v4.npz"
    if cache_path.exists() and not force:
        return _load_split_npz(cache_path)

    pd_dir = REPO_ROOT / "data" / "datasets" / "ics_plant_d_warehouse"
    ext_dir = pd_dir / "extended"
    ext_manifest = json.loads((ext_dir / "extended_manifest.json").read_text(encoding="utf-8"))
    orig_manifest = json.loads((pd_dir / "manifest.json").read_text(encoding="utf-8"))

    # Fit twin strictly on extended train benign captures (never on cal or test!)
    ben_dfs = [
        pd.read_csv(ext_dir / "train_benign_1.csv"),
        pd.read_csv(ext_dir / "train_benign_2.csv"),
    ]
    twin_fit_arr = np.vstack([df[PLANT_D_TWIN_SAFE_COLS].to_numpy(dtype=np.float64) for df in ben_dfs])
    twin = PhysicalTwinMonitor()
    twin.fit(twin_fit_arr, feature_names=PLANT_D_TWIN_SAFE_COLS)

    train_sc = [sc for sc in ext_manifest if sc.get("split") == "train"]
    cal_sc = [sc for sc in ext_manifest if sc.get("split") == "cal"]
    test_sc = list(orig_manifest) + [sc for sc in ext_manifest if sc.get("split") == "test"]

    X_tr, y_tr = _extract_plant_scenarios(train_sc, twin, PLANT_D_TWIN_SAFE_COLS)
    X_cal, y_cal = _extract_plant_scenarios(cal_sc, twin, PLANT_D_TWIN_SAFE_COLS)
    X_te, y_te = _extract_plant_scenarios(test_sc, twin, PLANT_D_TWIN_SAFE_COLS)

    tr = (X_tr, y_tr)
    cal = (X_cal, y_cal)
    te = (X_te, y_te)
    _save_split_npz(cache_path, tr, cal, te)
    print(f"[Plant-D] Capture-disjoint cached -> tr={len(X_tr)}, cal={len(X_cal)}, te={len(X_te)}")
    return tr, cal, te


def _augment_twin_neutral(X: np.ndarray, y: np.ndarray, frac: float = 0.5, seed: int = 7) -> Tuple[np.ndarray, np.ndarray]:
    """Create network-only (twin=0) copies of S7 Benign and network-observable attacks."""
    keep_classes = {"Benign", "Query_Rate_Flood", "PortScan", "Setpoint_Manipulation", "Actuator_Tampering"}
    mask = np.isin(y, list(keep_classes))
    X_sub = X[mask].copy()
    y_sub = y[mask].copy()
    if len(X_sub) == 0:
        return X_sub, y_sub
    n_take = max(1, int(len(X_sub) * frac))
    rng = np.random.default_rng(seed)
    idx = np.sort(rng.choice(len(X_sub), size=min(n_take, len(X_sub)), replace=False))
    X_aug = X_sub[idx].copy()
    X_aug[:, 44:46] = 0.0
    return X_aug, y_sub[idx]


def _balanced_benign(
    ics_ben_parts: List[np.ndarray],
    it_ben: np.ndarray,
    max_per_ics: int = 3000,
    max_it: int = 6000,
    seed: int = 42,
) -> np.ndarray:
    """Build a domain-balanced benign matrix for Stat/AE so IT does not drown out ICS."""
    rng = np.random.default_rng(seed)
    parts = []
    for arr in ics_ben_parts:
        if len(arr) == 0:
            continue
        if len(arr) > max_per_ics:
            idx = np.sort(rng.choice(len(arr), size=max_per_ics, replace=False))
            parts.append(arr[idx])
        else:
            parts.append(arr)
    if len(it_ben) > max_it:
        idx = np.sort(rng.choice(len(it_ben), size=max_it, replace=False))
        parts.append(it_ben[idx])
    elif len(it_ben) > 0:
        parts.append(it_ben)
    return np.vstack(parts)


def _train_pipeline(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_cal: np.ndarray,
    y_cal: np.ndarray,
    X_ben_tr: np.ndarray,
    X_ben_cal: np.ndarray,
    stat_threshold: float = 6.5,
) -> Tuple[Normalizer, StatisticalFilter, AttackClassifier, AutoencoderDetector]:
    norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4)
    X_tr_n = norm.fit_transform(X_tr)
    X_cal_n = norm.transform(X_cal)
    X_ben_tr_n = norm.transform(X_ben_tr)
    X_ben_cal_n = norm.transform(X_ben_cal)

    stat = StatisticalFilter(threshold=stat_threshold)
    stat.fit(X_ben_tr_n)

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
        k=3.5,
        quantile=99.0,
        hidden_dims=(64, 32, 8),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=8,
    )
    ae.fit(X_ben_tr_n, X_ben_cal_n, epochs=40, batch=256, lr=2e-3)
    return norm, stat, clf, ae


def _eval_with_site_local(
    name: str,
    X_te: np.ndarray,
    y_te: np.ndarray,
    X_cal_ben: np.ndarray,
    norm: Normalizer,
    stat: StatisticalFilter,
    clf: AttackClassifier,
    ae: AutoencoderDetector,
) -> Dict:
    r_zero = evaluate_domain(f"{name} (Zero-Shot)", X_te, y_te, norm, clf, stat, ae)
    if len(X_cal_ben) < 10:
        return {"zero_shot": r_zero, "site_local": None}
    Xn_cal = norm.transform(X_cal_ben)
    stat_local = StatisticalFilter(threshold=7.0 if len(Xn_cal) < 200 else 5.5)
    stat_local.fit(Xn_cal)
    import copy
    ae_local = copy.deepcopy(ae)
    ae_local.k = 3.5
    ae_local.recalibrate_site_local(Xn_cal)
    r_local = evaluate_domain(f"{name} (Site-Local Calibrated)", X_te, y_te, norm, clf, stat_local, ae_local)
    return {"zero_shot": r_zero, "site_local": r_local}


def main() -> None:
    t_start = time.perf_counter()

    # 1. Load all domains
    s7_dir = REPO_ROOT / "data" / "datasets" / "ics_level_control_v2" / "caches"
    d_tr = np.load(s7_dir / "ics_train_v4.npz", allow_pickle=False)
    d_cal = np.load(s7_dir / "ics_cal_v4.npz", allow_pickle=False)
    d_te = np.load(s7_dir / "ics_heldout_v4.npz", allow_pickle=False)
    X_a_tr, y_a_tr = d_tr["X"].astype(np.float32), d_tr["y"].astype(object)
    X_a_cal, y_a_cal = d_cal["X"].astype(np.float32), d_cal["y"].astype(object)
    X_a_te, y_a_te = d_te["X"].astype(np.float32), d_te["y"].astype(object)

    kit_dir = REPO_ROOT / "data" / "datasets" / "kit_s7_v4_cache"
    d_kit_tr = np.load(kit_dir / "kit_train_v4.npz", allow_pickle=False)
    d_kit_cal = np.load(kit_dir / "kit_cal_v4.npz", allow_pickle=False)
    d_kit_te = np.load(kit_dir / "kit_heldout_v4.npz", allow_pickle=False)
    X_kit_tr = d_kit_tr["X"].astype(np.float32)
    y_kit_tr = np.where(d_kit_tr["y"].astype(str) == "S7_Data_Modification", "Setpoint_Manipulation", d_kit_tr["y"].astype(str)).astype(object)
    X_kit_cal = d_kit_cal["X"].astype(np.float32)
    y_kit_cal = np.where(d_kit_cal["y"].astype(str) == "S7_Data_Modification", "Setpoint_Manipulation", d_kit_cal["y"].astype(str)).astype(object)
    X_kit_te = d_kit_te["X"].astype(np.float32)
    y_kit_te = np.where(d_kit_te["y"].astype(str) == "S7_Data_Modification", "Setpoint_Manipulation", d_kit_te["y"].astype(str)).astype(object)

    (X_b_tr, y_b_tr), (X_b_cal, y_b_cal), (X_b_te, y_b_te) = build_plant_b_cache()
    (X_d_tr, y_d_tr), (X_d_cal, y_d_cal), (X_d_te, y_d_te) = build_plant_d_cache()
    (X_edge_tr, y_edge_tr), (X_edge_cal, y_edge_cal), (X_edge_te, y_edge_te) = build_edge_iiotset_cache()
    (X_qut_tr, y_qut_tr), (X_qut_cal, y_qut_cal), (X_qut_te, y_qut_te) = build_qut_s7comm_cache()
    (X_cic_tr, y_cic_tr), (X_cic_cal, y_cic_cal), (X_cic_te, y_cic_te) = build_cic_modbus_cache()
    (X_lem_tr, y_lem_tr), (X_lem_cal, y_lem_cal), (X_lem_te, y_lem_te) = build_lemay_cache()
    (X_it_tr, y_it_tr), (X_it_cal, y_it_cal), (X_it_te, y_it_te) = load_it_iot_disjoint()

    X_kit_tr_b, y_kit_tr_b = _cap_sample(X_kit_tr, y_kit_tr, 15000, seed=1)
    X_edge_tr_b, y_edge_tr_b = _cap_sample(X_edge_tr, y_edge_tr, 25000, seed=2)
    X_it_tr_b, y_it_tr_b = _cap_sample(X_it_tr, y_it_tr, 40000, seed=3)

    X_kit_cal_b, y_kit_cal_b = _cap_sample(X_kit_cal, y_kit_cal, 3000, seed=11)
    X_edge_cal_b, y_edge_cal_b = _cap_sample(X_edge_cal, y_edge_cal, 4000, seed=12)
    X_it_cal_b, y_it_cal_b = _cap_sample(X_it_cal, y_it_cal, 4000, seed=13)

    # 2. Leave-One-Plant-Out (LOPO-D): ZERO Plant D in train/cal
    print("\n=== [1/3] Running LOPO-D (Train A+B+Ext, Test Unseen Plant D) ===")
    Xa_aug, ya_aug = _augment_twin_neutral(X_a_tr, y_a_tr, frac=0.6, seed=101)
    Xb_aug, yb_aug = _augment_twin_neutral(X_b_tr, y_b_tr, frac=0.6, seed=102)
    X_lopo_d_tr = np.vstack([
        X_a_tr, X_a_tr, X_a_tr, Xa_aug,
        X_b_tr, X_b_tr, X_b_tr, Xb_aug,
        X_kit_tr_b, X_qut_tr, X_qut_tr, X_cic_tr, X_lem_tr, X_lem_tr, X_edge_tr_b, X_it_tr_b,
    ])
    y_lopo_d_tr = np.concatenate([
        y_a_tr, y_a_tr, y_a_tr, ya_aug,
        y_b_tr, y_b_tr, y_b_tr, yb_aug,
        y_kit_tr_b, y_qut_tr, y_qut_tr, y_cic_tr, y_lem_tr, y_lem_tr, y_edge_tr_b, y_it_tr_b,
    ])
    X_lopo_d_cal = np.vstack([X_a_cal, X_b_cal, X_kit_cal_b, X_qut_cal, X_cic_cal, X_lem_cal, X_edge_cal_b, X_it_cal_b])
    y_lopo_d_cal = np.concatenate([y_a_cal, y_b_cal, y_kit_cal_b, y_qut_cal, y_cic_cal, y_lem_cal, y_edge_cal_b, y_it_cal_b])
    X_ben_tr_d = _balanced_benign(
        [X_a_tr[y_a_tr == "Benign"], Xa_aug[ya_aug == "Benign"], X_b_tr[y_b_tr == "Benign"], Xb_aug[yb_aug == "Benign"],
         X_kit_tr_b[y_kit_tr_b == "Benign"], X_qut_tr[y_qut_tr == "Benign"], X_lem_tr[y_lem_tr == "Benign"],
         X_cic_tr[y_cic_tr == "Benign"], X_edge_tr_b[y_edge_tr_b == "Benign"]],
        X_it_tr_b[y_it_tr_b == "Benign"],
    )
    X_ben_cal_d = _balanced_benign(
        [X_a_cal[y_a_cal == "Benign"], X_b_cal[y_b_cal == "Benign"], X_kit_cal_b[y_kit_cal_b == "Benign"],
         X_qut_cal[y_qut_cal == "Benign"], X_lem_cal[y_lem_cal == "Benign"], X_cic_cal[y_cic_cal == "Benign"],
         X_edge_cal_b[y_edge_cal_b == "Benign"]],
        X_it_cal_b[y_it_cal_b == "Benign"],
        max_per_ics=1500, max_it=2500,
    )
    n_ld, s_ld, c_ld, a_ld = _train_pipeline(X_lopo_d_tr, y_lopo_d_tr, X_lopo_d_cal, y_lopo_d_cal, X_ben_tr_d, X_ben_cal_d)
    lopo_d_res = _eval_with_site_local("LOPO-D Plant D Held-Out", X_d_te, y_d_te, X_d_cal[y_d_cal == "Benign"], n_ld, s_ld, c_ld, a_ld)
    print("  LOPO-D:", lopo_d_res)

    # 3. Leave-One-Plant-Out (LOPO-B): ZERO Plant B in train/cal
    print("\n=== [2/3] Running LOPO-B (Train A+D+Ext, Test Unseen Plant B) ===")
    Xd_aug, yd_aug = _augment_twin_neutral(X_d_tr, y_d_tr, frac=0.6, seed=103)
    X_lopo_b_tr = np.vstack([
        X_a_tr, X_a_tr, X_a_tr, Xa_aug,
        X_d_tr, X_d_tr, X_d_tr, Xd_aug,
        X_kit_tr_b, X_qut_tr, X_qut_tr, X_cic_tr, X_lem_tr, X_lem_tr, X_edge_tr_b, X_it_tr_b,
    ])
    y_lopo_b_tr = np.concatenate([
        y_a_tr, y_a_tr, y_a_tr, ya_aug,
        y_d_tr, y_d_tr, y_d_tr, yd_aug,
        y_kit_tr_b, y_qut_tr, y_qut_tr, y_cic_tr, y_lem_tr, y_lem_tr, y_edge_tr_b, y_it_tr_b,
    ])
    X_lopo_b_cal = np.vstack([X_a_cal, X_d_cal, X_kit_cal_b, X_qut_cal, X_cic_cal, X_lem_cal, X_edge_cal_b, X_it_cal_b])
    y_lopo_b_cal = np.concatenate([y_a_cal, y_d_cal, y_kit_cal_b, y_qut_cal, y_cic_cal, y_lem_cal, y_edge_cal_b, y_it_cal_b])
    X_ben_tr_b = _balanced_benign(
        [X_a_tr[y_a_tr == "Benign"], Xa_aug[ya_aug == "Benign"], X_d_tr[y_d_tr == "Benign"], Xd_aug[yd_aug == "Benign"],
         X_kit_tr_b[y_kit_tr_b == "Benign"], X_qut_tr[y_qut_tr == "Benign"], X_lem_tr[y_lem_tr == "Benign"],
         X_cic_tr[y_cic_tr == "Benign"], X_edge_tr_b[y_edge_tr_b == "Benign"]],
        X_it_tr_b[y_it_tr_b == "Benign"],
    )
    X_ben_cal_b = _balanced_benign(
        [X_a_cal[y_a_cal == "Benign"], X_d_cal[y_d_cal == "Benign"], X_kit_cal_b[y_kit_cal_b == "Benign"],
         X_qut_cal[y_qut_cal == "Benign"], X_lem_cal[y_lem_cal == "Benign"], X_cic_cal[y_cic_cal == "Benign"],
         X_edge_cal_b[y_edge_cal_b == "Benign"]],
        X_it_cal_b[y_it_cal_b == "Benign"],
        max_per_ics=1500, max_it=2500,
    )
    n_lb, s_lb, c_lb, a_lb = _train_pipeline(X_lopo_b_tr, y_lopo_b_tr, X_lopo_b_cal, y_lopo_b_cal, X_ben_tr_b, X_ben_cal_b)
    X_b_lopo_cal = np.vstack([X_b_tr[y_b_tr == "Benign"], X_b_cal[y_b_cal == "Benign"]])
    lopo_b_res = _eval_with_site_local("LOPO-B Plant B Held-Out", X_b_te, y_b_te, X_b_lopo_cal, n_lb, s_lb, c_lb, a_lb)
    print("  LOPO-B:", lopo_b_res)

    # 4. Train Final Multi-Plant candidate-universal-ics-v5
    print("\n=== [3/3] Training candidate-universal-ics-v5 (A + B + D + External, 0% leakage) ===")
    X_tr = np.vstack([
        X_a_tr, X_a_tr, X_a_tr, Xa_aug,
        X_b_tr, X_b_tr, X_b_tr, Xb_aug,
        X_d_tr, X_d_tr, X_d_tr, Xd_aug,
        X_kit_tr_b, X_qut_tr, X_qut_tr, X_cic_tr, X_lem_tr, X_lem_tr, X_edge_tr_b, X_it_tr_b,
    ])
    y_tr = np.concatenate([
        y_a_tr, y_a_tr, y_a_tr, ya_aug,
        y_b_tr, y_b_tr, y_b_tr, yb_aug,
        y_d_tr, y_d_tr, y_d_tr, yd_aug,
        y_kit_tr_b, y_qut_tr, y_qut_tr, y_cic_tr, y_lem_tr, y_lem_tr, y_edge_tr_b, y_it_tr_b,
    ])
    X_cal = np.vstack([X_a_cal, X_b_cal, X_d_cal, X_kit_cal_b, X_qut_cal, X_cic_cal, X_lem_cal, X_edge_cal_b, X_it_cal_b])
    y_cal = np.concatenate([y_a_cal, y_b_cal, y_d_cal, y_kit_cal_b, y_qut_cal, y_cic_cal, y_lem_cal, y_edge_cal_b, y_it_cal_b])
    X_ben_tr = _balanced_benign(
        [X_a_tr[y_a_tr == "Benign"], Xa_aug[ya_aug == "Benign"],
         X_b_tr[y_b_tr == "Benign"], Xb_aug[yb_aug == "Benign"],
         X_d_tr[y_d_tr == "Benign"], Xd_aug[yd_aug == "Benign"],
         X_kit_tr_b[y_kit_tr_b == "Benign"], X_qut_tr[y_qut_tr == "Benign"], X_lem_tr[y_lem_tr == "Benign"],
         X_cic_tr[y_cic_tr == "Benign"], X_edge_tr_b[y_edge_tr_b == "Benign"]],
        X_it_tr_b[y_it_tr_b == "Benign"],
    )
    X_ben_cal = _balanced_benign(
        [X_a_cal[y_a_cal == "Benign"], X_b_cal[y_b_cal == "Benign"], X_d_cal[y_d_cal == "Benign"],
         X_kit_cal_b[y_kit_cal_b == "Benign"], X_qut_cal[y_qut_cal == "Benign"], X_lem_cal[y_lem_cal == "Benign"],
         X_cic_cal[y_cic_cal == "Benign"], X_edge_cal_b[y_edge_cal_b == "Benign"]],
        X_it_cal_b[y_it_cal_b == "Benign"],
        max_per_ics=1500, max_it=2500,
    )

    norm, stat, clf, ae = _train_pipeline(X_tr, y_tr, X_cal, y_cal, X_ben_tr, X_ben_cal)

    importances = clf.model.feature_importances_
    top_idx = np.argsort(importances)[::-1][:10]
    top_feats = [(FEATURE_NAMES_V4[i], round(float(importances[i]), 4)) for i in top_idx]
    win_bwd_share = round(float(importances[FEATURE_NAMES_V4.index("init_win_bytes_bwd")]), 4)
    print("\nTop 10 Features:", top_feats)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    norm.save(OUT_DIR / "normalizer.pkl")
    stat.save(OUT_DIR / "statistical.pkl")
    clf.save(OUT_DIR / "classifier.pkl")
    ae.save(OUT_DIR / "autoencoder.pt")

    print("\n=== Evaluating candidate-universal-ics-v5 Held-Out & Zero-Shot Unseen ===")
    results = []
    for dom_name, Xt, yt in [
        ("S7-1500 LevelControl Plant A (Held-Out)", X_a_te, y_a_te),
        ("S7-1500 PickPlace Plant B (Held-Out)", X_b_te, y_b_te),
        ("S7-1500 Warehouse Plant D (Held-Out)", X_d_te, y_d_te),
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

    # Site-local calibrated eval on Plant D and Plant B held-out
    plant_d_site = _eval_with_site_local("Plant D Held-Out", X_d_te, y_d_te, X_d_cal[y_d_cal == "Benign"], norm, stat, clf, ae)
    plant_b_site = _eval_with_site_local("Plant B Held-Out", X_b_te, y_b_te, X_b_cal[y_b_cal == "Benign"], norm, stat, clf, ae)

    # Zero-shot NEVER-SEEN clean ICS captures
    p_4sics_list = list((REPO_ROOT / "data" / "datasets" / "external" / "ics_s7_dnp3_pcap").rglob("4SICS-GeekLounge-151021.pcap"))
    if p_4sics_list:
        X_4s, _, _, _ = _safe_extract_pcap(p_4sics_list[0], max_flows=5000, schema_version="v4", filter_lan_noise=True)
        if len(X_4s):
            r_4s = evaluate_domain("4SICS-GeekLounge-151021 (Zero-Shot Unseen)", X_4s, np.full(len(X_4s), "Benign", dtype=object), norm, clf, stat, ae)
            results.append(r_4s)
            print(f"  {r_4s}")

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

    r_wustl = evaluate_wustl_iiot_2021(norm, clf, stat, ae)
    results.append(r_wustl)
    print(f"  {r_wustl}")

    report = {
        "model": "candidate-universal-ics-v5",
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
        "train_rows": int(len(X_tr)),
        "cal_rows": int(len(X_cal)),
        "init_win_bytes_bwd_importance": win_bwd_share,
        "top_10_features": top_feats,
        "lopo_plant_d": lopo_d_res,
        "lopo_plant_b": lopo_b_res,
        "plant_d_heldout_site_local": plant_d_site,
        "plant_b_heldout_site_local": plant_b_site,
        "evaluations": results,
    }
    (OUT_DIR / "universal_v5_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    ds_hashes = {
        "ics_level_control_v2": sha256_file(s7_dir / "ics_cal_v4.npz"),
        "ics_plant_b_pickplace": sha256_file(CACHE_DIR / "plant_b_v4.npz"),
        "ics_plant_d_warehouse": sha256_file(CACHE_DIR / "plant_d_v4.npz"),
        "kit_s7_attacks": sha256_file(kit_dir / "kit_cal_v4.npz"),
        "qut_s7comm_2017": sha256_file(CACHE_DIR / "qut_s7comm_v4.npz"),
        "lemay_modbus_2016": sha256_file(CACHE_DIR / "lemay_modbus_v4.npz"),
        "cic_modbus_2023": sha256_file(CACHE_DIR / "cic_modbus_2023_v4.npz"),
        "edge_iiotset_pcaps": sha256_file(CACHE_DIR / "edge_iiotset_v4.npz"),
    }
    write_artifact_manifest(
        OUT_DIR,
        dataset_entries=[{"id": k, "sha256": v} for k, v in ds_hashes.items()],
        metrics={"evaluations": results, "lopo_d": lopo_d_res, "lopo_b": lopo_b_res},
        classes=CLASSES_V4,
        abstention_threshold=0.60,
        code_revision=subprocess.check_output(["git", "rev-parse", "--short=16", "HEAD"], text=True).strip(),
        production_approved=False,
        autoencoder_metadata={
            "architecture": "hybrid_res_ae",
            "hidden_dims": [64, 32, 8],
            "k": 3.5,
            "n_latent_clusters": 8,
            "quantile": 99.0,
            "threshold": float(ae.threshold),
            "threshold_status": "calibrated_disjoint_balanced_validation_p99",
        },
        candidate_status="shadow_only_not_promoted",
        coverage_contract={
            "schema_version": "cyberguard-coverage-contract-v1",
            "telemetry_profile": "universal-ics-it-iot-v5",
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
            "calibration_source": "disjoint_multi_plant_balanced_cal_split",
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
