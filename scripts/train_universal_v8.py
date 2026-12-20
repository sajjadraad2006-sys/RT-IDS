"""Multi-Plant Universal ICS v8 Trainer (Capture-Disjoint Expanded Plant B + Track 1 OT Parsers).

Builds ``candidate-universal-ics-v8`` by replacing the tiny 138-flow Plant B
chronological split with the capture-disjoint 24-session Plant B extended
dataset (``data/datasets/ics_plant_b_pickplace/extended/``) while keeping the
original 5-scenario ``manifest.json`` untouched inside the held-out test set.

Also adds:
1. Diverse legitimate HMI ``Min_Wait_ms`` writes & multi-cadence SCADA polling
   during Plant B benign sessions (reduces false positives on real PLC writes).
2. Explicit ``cal`` benign pool (>= 150 flows) enabling valid guarded site-local
   calibration on Plant B without small-sample variance collapse.
3. Full LOPO-B evaluation + side-by-side ``v7`` vs ``v8`` comparison across all
   18 held-out & zero-shot domains.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, Tuple

import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.train_universal_v6 as v6
from backend.detection.features import FEATURE_NAMES_V4, FEATURE_SCHEMA_V4, ICS_OT_PORTS
from backend.detection.integrity import (
    PIPELINE_V2_VERSION,
    ROUTING_V2_SCHEMA_VERSION,
    sha256_file,
    validate_artifact_bundle,
    write_artifact_manifest,
)
from backend.detection.pcap_extractor import extract_pcap_flows
from backend.safety.physical_twin import PhysicalTwinMonitor
from scripts.train_universal_v4_plus import (
    CACHE_DIR,
    CLASSES_V4,
    _cap_sample,
    _load_split_npz,
    _save_split_npz,
    build_cic_modbus_cache,
    build_edge_iiotset_cache,
    build_lemay_cache,
    build_qut_s7comm_cache,
    evaluate_domain,
    load_it_iot_disjoint,
)
from scripts.train_universal_v5 import (
    PLANT_B_TWIN_COLS,
    _augment_twin_neutral,
    _balanced_benign,
    build_plant_d_cache,
)

V7_PUBLIC_CACHE = CACHE_DIR / "public_plc_real_v7.npz"
V7_DIR = REPO_ROOT / "data" / "models" / "candidates" / "candidate-universal-ics-v7"
OUT_DIR = REPO_ROOT / "data" / "models" / "candidates" / "candidate-universal-ics-v8"


def _empty() -> np.ndarray:
    return np.zeros((0, len(FEATURE_NAMES_V4)), dtype=np.float32)


def _extract_plant_b_scenarios(scenarios: list[dict], twin: PhysicalTwinMonitor) -> Tuple[np.ndarray, np.ndarray]:
    Xs, ys = [], []
    for sc in scenarios:
        p = Path(sc["pcap"])
        c = Path(sc["csv"])
        if not p.exists() or not c.exists():
            continue
        df = pd.read_csv(c)
        X, ts_ns, flows, _ = extract_pcap_flows(
            p, idle_timeout_sec=2.0, active_timeout_sec=2.0, schema_version="v4", filter_lan_noise=False
        )
        if len(X) == 0:
            continue
        res_scores, conf_scores = twin.score_sequence(df[PLANT_B_TWIN_COLS].to_numpy(dtype=np.float64))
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
        name_low = sc.get("name", "").lower()
        if a_s is not None and a_e is not None:
            mask = (t_flow >= float(a_s)) & (t_flow <= float(a_e))
            is_102 = np.array([f.get("dst_port") == 102 or f.get("src_port") == 102 for f in flows])
            if sc["name"] == "attack_query_flood_portscan":
                y[mask & is_102] = "Query_Rate_Flood"
                y[mask & (~is_102)] = "PortScan"
            elif "portscan" in name_low:
                y[mask & (~is_102)] = "PortScan"
            elif "flood" in name_low:
                y[mask & is_102] = "Query_Rate_Flood"
            else:
                y[mask] = lbl
        Xs.append(X.astype(np.float32))
        ys.append(y)
    if not Xs:
        return _empty(), np.array([], dtype=object)
    return np.vstack(Xs), np.concatenate(ys)


def build_plant_b_v8_cache(force: bool = True):
    cache_path = CACHE_DIR / "plant_b_v8.npz"
    if cache_path.exists() and not force:
        return _load_split_npz(cache_path)

    pb_dir = REPO_ROOT / "data" / "datasets" / "ics_plant_b_pickplace"
    ext_dir = pb_dir / "extended"
    ext_manifest = json.loads((ext_dir / "extended_manifest.json").read_text(encoding="utf-8"))
    orig_manifest = json.loads((pb_dir / "manifest.json").read_text(encoding="utf-8"))

    # Fit twin STRICTLY on extended train benign captures (zero cal/test leakage!)
    ben_dfs = [
        pd.read_csv(sc["csv"])
        for sc in ext_manifest
        if sc.get("split") == "train" and "benign" in sc.get("name", "").lower()
    ]
    twin_fit = np.vstack([df[PLANT_B_TWIN_COLS].to_numpy(dtype=np.float64) for df in ben_dfs])
    twin = PhysicalTwinMonitor().fit(twin_fit, feature_names=PLANT_B_TWIN_COLS)

    train_sc = [sc for sc in ext_manifest if sc.get("split") == "train"]
    cal_sc = [sc for sc in ext_manifest if sc.get("split") == "cal"]
    test_sc = list(orig_manifest) + [sc for sc in ext_manifest if sc.get("split") == "test"]

    tr = _extract_plant_b_scenarios(train_sc, twin)
    cal = _extract_plant_b_scenarios(cal_sc, twin)
    te = _extract_plant_b_scenarios(test_sc, twin)

    _save_split_npz(cache_path, tr, cal, te)
    for tag, (Xs, ys) in (("tr", tr), ("cal", cal), ("te", te)):
        u, c = np.unique(ys.astype(str), return_counts=True)
        print(f"[Plant-B v8] {tag} ({len(Xs)}): " + ", ".join(f"{a}={b}" for a, b in zip(u, c)))
    return tr, cal, te


def main() -> None:
    t_start = time.perf_counter()
    print("=== Building / Loading Datasets for candidate-universal-ics-v8 ===")

    (X_b_tr, y_b_tr), (X_b_cal, y_b_cal), (X_b_te, y_b_te) = build_plant_b_v8_cache(force=True)
    (X_d_tr, y_d_tr), (X_d_cal, y_d_cal), (X_d_te, y_d_te) = build_plant_d_cache(force=False)
    (X_edge_tr, y_edge_tr), (X_edge_cal, y_edge_cal), (X_edge_te, y_edge_te) = build_edge_iiotset_cache(force=False)
    (X_qut_tr, y_qut_tr), (X_qut_cal, y_qut_cal), (X_qut_te, y_qut_te) = build_qut_s7comm_cache(force=False)
    (X_cic_tr, y_cic_tr), (X_cic_cal, y_cic_cal), (X_cic_te, y_cic_te) = build_cic_modbus_cache(force=False)
    (X_lem_tr, y_lem_tr), (X_lem_cal, y_lem_cal), (X_lem_te, y_lem_te) = build_lemay_cache(force=False)
    (X_it_tr, y_it_tr), (X_it_cal, y_it_cal), (X_it_te, y_it_te) = load_it_iot_disjoint()

    d_pub = np.load(V7_PUBLIC_CACHE, allow_pickle=False)
    pub = {k: d_pub[k] for k in d_pub.files}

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

    def _ben_xy(X: np.ndarray):
        return X.astype(np.float32), np.full(len(X), "Benign", dtype=object)

    X_pub_tr = np.vstack([
        pub["sics_d1_tr"],
        np.repeat(pub["gym_tr"], 10, axis=0) if len(pub["gym_tr"]) else _empty(),
        np.repeat(pub["s7_tr"], 15, axis=0) if len(pub["s7_tr"]) else _empty(),
        np.repeat(pub["p1_tr"], 5, axis=0) if len(pub["p1_tr"]) else _empty(),
        np.repeat(pub["mb_tr"], 5, axis=0) if len(pub["mb_tr"]) else _empty(),
    ])
    X_pub_cal = np.vstack([
        pub["sics_d1_cal"],
        np.repeat(pub["gym_cal"], 5, axis=0) if len(pub["gym_cal"]) else _empty(),
        np.repeat(pub["s7_cal"], 5, axis=0) if len(pub["s7_cal"]) else _empty(),
        pub["p1_cal"],
        pub["mb_cal"],
    ])
    X_pub_tr, y_pub_tr = _ben_xy(X_pub_tr)
    X_pub_cal, y_pub_cal = _ben_xy(X_pub_cal)

    X_kit_tr_b, y_kit_tr_b = _cap_sample(X_kit_tr, y_kit_tr, 15000, seed=1)
    X_edge_tr_b, y_edge_tr_b = _cap_sample(X_edge_tr, y_edge_tr, 25000, seed=2)
    X_it_tr_b, y_it_tr_b = _cap_sample(X_it_tr, y_it_tr, 35000, seed=3)
    X_kit_cal_b, y_kit_cal_b = _cap_sample(X_kit_cal, y_kit_cal, 3000, seed=11)
    X_edge_cal_b, y_edge_cal_b = _cap_sample(X_edge_cal, y_edge_cal, 4000, seed=12)
    X_it_cal_b, y_it_cal_b = _cap_sample(X_it_cal, y_it_cal, 4000, seed=13)

    Xa_aug, ya_aug = _augment_twin_neutral(X_a_tr, y_a_tr, frac=0.6, seed=101)
    Xb_aug, yb_aug = _augment_twin_neutral(X_b_tr, y_b_tr, frac=0.6, seed=102)
    Xd_aug, yd_aug = _augment_twin_neutral(X_d_tr, y_d_tr, frac=0.6, seed=103)

    # 1. LOPO-B on expanded held-out Plant B (zero Plant B in train/cal!)
    print("\n=== [1/2] LOPO-B (Train A+D+Public+Ext, Test Unseen Expanded Plant B) ===")
    X_lb_tr = np.vstack([
        X_a_tr, X_a_tr, X_a_tr, Xa_aug,
        X_d_tr, X_d_tr, X_d_tr, Xd_aug,
        X_pub_tr,
        X_kit_tr_b, X_qut_tr, X_qut_tr, X_qut_tr, X_cic_tr, X_lem_tr, X_lem_tr, X_edge_tr_b, X_it_tr_b,
    ])
    y_lb_tr = np.concatenate([
        y_a_tr, y_a_tr, y_a_tr, ya_aug,
        y_d_tr, y_d_tr, y_d_tr, yd_aug,
        y_pub_tr,
        y_kit_tr_b, y_qut_tr, y_qut_tr, y_qut_tr, y_cic_tr, y_lem_tr, y_lem_tr, y_edge_tr_b, y_it_tr_b,
    ])
    X_lb_cal = np.vstack([X_a_cal, X_d_cal, X_pub_cal, X_kit_cal_b, X_qut_cal, X_cic_cal, X_lem_cal, X_edge_cal_b, X_it_cal_b])
    y_lb_cal = np.concatenate([y_a_cal, y_d_cal, y_pub_cal, y_kit_cal_b, y_qut_cal, y_cic_cal, y_lem_cal, y_edge_cal_b, y_it_cal_b])
    X_ben_tr_lb = _balanced_benign(
        [X_a_tr[y_a_tr == "Benign"], Xa_aug[ya_aug == "Benign"], X_d_tr[y_d_tr == "Benign"], Xd_aug[yd_aug == "Benign"],
         X_kit_tr_b[y_kit_tr_b == "Benign"], X_qut_tr[y_qut_tr == "Benign"], X_lem_tr[y_lem_tr == "Benign"],
         X_cic_tr[y_cic_tr == "Benign"], X_edge_tr_b[y_edge_tr_b == "Benign"], X_pub_tr],
        X_it_tr_b[y_it_tr_b == "Benign"], max_per_ics=3000, max_it=5000,
    )
    X_ben_cal_lb = _balanced_benign(
        [X_a_cal[y_a_cal == "Benign"], X_d_cal[y_d_cal == "Benign"], X_kit_cal_b[y_kit_cal_b == "Benign"],
         X_qut_cal[y_qut_cal == "Benign"], X_lem_cal[y_lem_cal == "Benign"], X_cic_cal[y_cic_cal == "Benign"],
         X_edge_cal_b[y_edge_cal_b == "Benign"], X_pub_cal],
        X_it_cal_b[y_it_cal_b == "Benign"], max_per_ics=1500, max_it=2500,
    )
    n_lb, s_lb, c_lb, a_lb = v6._train_pipeline_v6(X_lb_tr, y_lb_tr, X_lb_cal, y_lb_cal, X_ben_tr_lb, X_ben_cal_lb)
    lopo_b_res = v6._eval_with_guarded_site_local("LOPO-B Plant B v8 Held-Out", X_b_te, y_b_te, X_b_cal[y_b_cal == "Benign"], n_lb, s_lb, c_lb, a_lb)
    print("  LOPO-B:", lopo_b_res)

    # 2. Final candidate-universal-ics-v8 (A + expanded B + D + Public + Ext)
    X_tr = np.vstack([
        X_a_tr, X_a_tr, X_a_tr, Xa_aug,
        X_b_tr, X_b_tr, Xb_aug,
        X_d_tr, X_d_tr, X_d_tr, Xd_aug,
        X_pub_tr,
        X_kit_tr_b, X_qut_tr, X_qut_tr, X_qut_tr, X_cic_tr, X_lem_tr, X_lem_tr, X_edge_tr_b, X_it_tr_b,
    ])
    y_tr = np.concatenate([
        y_a_tr, y_a_tr, y_a_tr, ya_aug,
        y_b_tr, y_b_tr, yb_aug,
        y_d_tr, y_d_tr, y_d_tr, yd_aug,
        y_pub_tr,
        y_kit_tr_b, y_qut_tr, y_qut_tr, y_qut_tr, y_cic_tr, y_lem_tr, y_lem_tr, y_edge_tr_b, y_it_tr_b,
    ])
    X_cal = np.vstack([
        X_a_cal, X_b_cal, X_d_cal, X_pub_cal,
        X_kit_cal_b, X_qut_cal, X_cic_cal, X_lem_cal, X_edge_cal_b, X_it_cal_b,
    ])
    y_cal = np.concatenate([
        y_a_cal, y_b_cal, y_d_cal, y_pub_cal,
        y_kit_cal_b, y_qut_cal, y_cic_cal, y_lem_cal, y_edge_cal_b, y_it_cal_b,
    ])
    X_ben_tr = _balanced_benign(
        [
            X_a_tr[y_a_tr == "Benign"], Xa_aug[ya_aug == "Benign"],
            X_b_tr[y_b_tr == "Benign"], Xb_aug[yb_aug == "Benign"],
            X_d_tr[y_d_tr == "Benign"], Xd_aug[yd_aug == "Benign"],
            X_kit_tr_b[y_kit_tr_b == "Benign"], X_qut_tr[y_qut_tr == "Benign"],
            X_lem_tr[y_lem_tr == "Benign"], X_cic_tr[y_cic_tr == "Benign"],
            X_edge_tr_b[y_edge_tr_b == "Benign"], X_pub_tr,
        ],
        X_it_tr_b[y_it_tr_b == "Benign"], max_per_ics=3000, max_it=5000,
    )
    X_ben_cal = _balanced_benign(
        [
            X_a_cal[y_a_cal == "Benign"], X_b_cal[y_b_cal == "Benign"], X_d_cal[y_d_cal == "Benign"],
            X_kit_cal_b[y_kit_cal_b == "Benign"], X_qut_cal[y_qut_cal == "Benign"],
            X_lem_cal[y_lem_cal == "Benign"], X_cic_cal[y_cic_cal == "Benign"],
            X_edge_cal_b[y_edge_cal_b == "Benign"], X_pub_cal,
        ],
        X_it_cal_b[y_it_cal_b == "Benign"], max_per_ics=1500, max_it=2500,
    )

    print(f"\n=== [2/2] Training candidate-universal-ics-v8 (train={len(X_tr)}, cal={len(X_cal)}, ben_tr={len(X_ben_tr)}, ben_cal={len(X_ben_cal)}) ===")
    norm, stat, clf, ae = v6._train_pipeline_v6(X_tr, y_tr, X_cal, y_cal, X_ben_tr, X_ben_cal, stat_quantile=99.5, ae_quantile=99.0)

    importances = clf.model.feature_importances_
    top_idx = np.argsort(importances)[::-1][:10]
    top_feats = [(FEATURE_NAMES_V4[i], round(float(importances[i]), 4)) for i in top_idx]
    print("Top 10 Features:", top_feats)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    norm.save(OUT_DIR / "normalizer.pkl")
    stat.save(OUT_DIR / "statistical.pkl")
    clf.save(OUT_DIR / "classifier.pkl")
    ae.save(OUT_DIR / "autoencoder.pt")

    eval_sets = [
        ("S7-1500 LevelControl Plant A (Held-Out)", X_a_te, y_a_te),
        ("S7-1500 PickPlace Plant B v8 (Held-Out)", X_b_te, y_b_te),
        ("S7-1500 Warehouse Plant D (Held-Out)", X_d_te, y_d_te),
        ("KIT S7-1512/1516 (Held-Out)", X_kit_te, y_kit_te),
        ("QUT S7comm 2017 (Held-Out)", X_qut_te, y_qut_te),
        ("Lemay Modbus 2016 (Held-Out)", X_lem_te, y_lem_te),
        ("CIC Modbus 2023 ied4c+ext (Held-Out)", X_cic_te, y_cic_te),
        ("Edge-IIoTset (Held-Out)", X_edge_te, y_edge_te),
        ("IT/IoT unified_v4 (Held-Out)", X_it_te, y_it_te),
        ("gymgit S7-300/400 WinCC (File-Disjoint Held-Out)", pub["gym_te"], np.full(len(pub["gym_te"]), "Benign", dtype=object)),
        ("Siemens S7-1200/1511 (File-Disjoint Held-Out)", pub["s7_te"], np.full(len(pub["s7_te"]), "Benign", dtype=object)),
        ("ITI Plant1 Multi-Protocol (Held-Out)", pub["p1_te"], np.full(len(pub["p1_te"]), "Benign", dtype=object)),
        ("ITI ModbusTCP (Held-Out)", pub["mb_te"], np.full(len(pub["mb_te"]), "Benign", dtype=object)),
        ("4SICS-GeekLounge-151021 Day2 (Zero-Shot Unseen)", pub["sics_d2_te"], np.full(len(pub["sics_d2_te"]), "Benign", dtype=object)),
        ("4SICS-GeekLounge-151022 Day3 (Zero-Shot Unseen)", pub["sics_d3_te"], np.full(len(pub["sics_d3_te"]), "Benign", dtype=object)),
        ("S7-300 Download/Stop Ops (Zero-Shot OOD)", pub["gym_ood_ops"], np.full(len(pub["gym_ood_ops"]), "Actuator_Tampering", dtype=object)),
        ("S7-1200/1511 Download/Fault (Zero-Shot OOD)", pub["s7_ops"], np.full(len(pub["s7_ops"]), "Actuator_Tampering", dtype=object)),
        ("ITI EtherNet/IP PLC Attacks (Zero-Shot OOD)", pub["eip_ood"], np.full(len(pub["eip_ood"]), "Actuator_Tampering", dtype=object)),
    ]

    v7_pipe = v6._load_pipeline_dir(V7_DIR) if (V7_DIR / "artifacts.json").exists() else None
    v8_results, v7_results = [], []
    print("\n=== Side-by-Side Comparison: v7 vs v8 (Expanded Plant B) ===")
    for dom_name, Xt, yt in eval_sets:
        if len(Xt) == 0:
            continue
        r8 = evaluate_domain(dom_name, Xt, yt, norm, clf, stat, ae)
        v8_results.append(r8)
        if v7_pipe is not None:
            r7 = evaluate_domain(dom_name, Xt, yt, v7_pipe[0], v7_pipe[2], v7_pipe[1], v7_pipe[3])
            v7_results.append(r7)
            print(
                f"  {dom_name:48s} | "
                f"v7: F1={r7['pipeline_f1']:.3f} FPR={r7['pipeline_fpr']:.3f} mF1={r7['macro_f1']:.3f} | "
                f"v8: F1={r8['pipeline_f1']:.3f} FPR={r8['pipeline_fpr']:.3f} mF1={r8['macro_f1']:.3f}"
            )
        else:
            print(f"  {dom_name:48s} | v8: F1={r8['pipeline_f1']:.3f} FPR={r8['pipeline_fpr']:.3f} mF1={r8['macro_f1']:.3f}")

    plant_b_site = v6._eval_with_guarded_site_local("Plant B v8 Held-Out", X_b_te, y_b_te, X_b_cal[y_b_cal == "Benign"], norm, stat, clf, ae)
    plant_d_site = v6._eval_with_guarded_site_local("Plant D Held-Out", X_d_te, y_d_te, X_d_cal[y_d_cal == "Benign"], norm, stat, clf, ae)

    report: Dict = {
        "model": "candidate-universal-ics-v8",
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
        "ics_ot_ports": sorted(ICS_OT_PORTS),
        "train_rows": int(len(X_tr)),
        "cal_rows": int(len(X_cal)),
        "stat_threshold_calibrated_p99_5": round(float(stat.threshold), 4),
        "ae_threshold_calibrated_p99": round(float(ae.threshold), 4),
        "top_10_features": top_feats,
        "lopo_plant_b_v8": lopo_b_res,
        "plant_b_v8_heldout_site_local": plant_b_site,
        "plant_d_heldout_site_local": plant_d_site,
        "evaluations_v8": v8_results,
        "evaluations_v7_same_splits": v7_results,
    }
    (OUT_DIR / "universal_v8_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    ds_hashes = {
        "ics_level_control_v2": sha256_file(s7_dir / "ics_cal_v4.npz"),
        "ics_plant_b_v8": sha256_file(CACHE_DIR / "plant_b_v8.npz"),
        "ics_plant_d_warehouse": sha256_file(CACHE_DIR / "plant_d_v4.npz"),
        "public_plc_real_v7": sha256_file(V7_PUBLIC_CACHE),
        "kit_s7_attacks": sha256_file(kit_dir / "kit_cal_v4.npz"),
        "qut_s7comm_2017": sha256_file(CACHE_DIR / "qut_s7comm_v4.npz"),
        "lemay_modbus_2016": sha256_file(CACHE_DIR / "lemay_modbus_v4.npz"),
        "cic_modbus_2023": sha256_file(CACHE_DIR / "cic_modbus_2023_v4.npz"),
        "edge_iiotset_pcaps": sha256_file(CACHE_DIR / "edge_iiotset_v4.npz"),
    }
    write_artifact_manifest(
        OUT_DIR,
        dataset_entries=[{"id": k, "sha256": v} for k, v in ds_hashes.items()],
        metrics={"evaluations": v8_results, "v7_comparison": v7_results, "lopo_b": lopo_b_res},
        classes=CLASSES_V4,
        abstention_threshold=0.60,
        code_revision=subprocess.check_output(["git", "rev-parse", "--short=16", "HEAD"], text=True).strip(),
        production_approved=False,
        autoencoder_metadata={
            "architecture": "hybrid_res_ae",
            "hidden_dims": [96, 48, 12],
            "k": 3.5,
            "n_latent_clusters": 16,
            "quantile": 99.0,
            "threshold": float(ae.threshold),
            "threshold_status": "calibrated_disjoint_multi_vendor_plc_balanced_p99",
        },
        candidate_status="shadow_only_not_promoted",
        coverage_contract={
            "schema_version": "cyberguard-coverage-contract-v1",
            "telemetry_profile": "universal-ics-it-iot-v8",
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
            "calibration_source": "disjoint_multi_plant_multi_vendor_balanced_cal_split",
            "calibration_dataset_hashes": ds_hashes,
        },
        evaluation_only=True,
        feature_schema_version=FEATURE_SCHEMA_V4,
    )
    print(f"\nBundle validation: {validate_artifact_bundle(OUT_DIR)}")
    print(f"Done in {time.perf_counter() - t_start:.1f}s")


if __name__ == "__main__":
    main()
