"""Multi-Plant Universal ICS v6 Trainer & Honest Cross-Plant Benchmark.

Builds ``candidate-universal-ics-v6`` addressing every real data and calibration
gap diagnosed in ``candidate-universal-ics-v5``:
1. Adds REAL multi-vendor PLC/SCADA benign captures (zero overlap with held-out tests):
   - ``gymgit/s7-pcaps`` (S7-300/S7-400 + WinCC + TIA Portal + Snap7, file-disjoint split)
   - ``ics_s7_dnp3_pcap/S7`` (S7-1200/1511 HMI/cyclic/status, file-disjoint split;
     block-download PCAPs held out separately)
   - ``ITI/Combined/Plant1.pcap`` (chronological 70/15/15 split)
   - ``ITI/ModbusTCP`` (real Modbus TCP captures, file/chronological split)
   - ``4SICS-GeekLounge-151020.pcap`` (Day 1 ONLY -> train/cal; Day 2 ``151021``
     and Day 3 ``151022`` stay 100% UNSEEN Zero-Shot Held-Out!)
2. Evaluates ``ITI/openics`` EtherNet/IP PLC attack/change PCAPs (LockPLC,
   FirmwareChange, Reboot, SoftwareDownload, ChangePortConfig, etc.) as an
   unseen multi-protocol PLC OOD benchmark.
3. Empirically calibrates ``StatisticalFilter.threshold`` on the disjoint
   domain-balanced ICS+IT benign validation split (p99.5) instead of a hardcoded
   6.5 threshold that caused 100% of KIT's false positives (col 45) and 100% of
   4SICS-151021's statistical false positives (col 23).
4. Expands ``HybridResAE`` to ``n_latent_clusters=16`` and ``hidden_dims=(96, 48, 12)``
   trained on domain-balanced multi-protocol industrial + IT benign flows so
   real S7-1200/1511/300/400 HMI/WinCC traffic stops triggering high AE FPR.
5. Guards site-local calibration so small benign pools (e.g., Plant D's 42 rows)
   cannot collapse variance and blow up FPR (7.58% -> 56.06% in v5).
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np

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
from backend.detection.statistical import StatisticalFilter
from scripts.train_universal_v4_plus import (
    CACHE_DIR,
    CLASSES_V4,
    _cap_sample,
    _chronological_split,
    _safe_extract_pcap,
    evaluate_domain,
    load_it_iot_disjoint,
)
from scripts.train_universal_v5 import (
    _augment_twin_neutral,
    _balanced_benign,
    build_plant_b_cache,
    build_plant_d_cache,
)
from scripts.train_universal_v4_plus import (
    build_cic_modbus_cache,
    build_edge_iiotset_cache,
    build_lemay_cache,
    build_qut_s7comm_cache,
)

V5_DIR = REPO_ROOT / "data" / "models" / "candidates" / "candidate-universal-ics-v5"
OUT_DIR = REPO_ROOT / "data" / "models" / "candidates" / "candidate-universal-ics-v6"
PUBLIC_DIR = REPO_ROOT / "data" / "datasets" / "external" / "public_plc_pcaps"
ICS_S7_DNP3_DIR = REPO_ROOT / "data" / "datasets" / "external" / "ics_s7_dnp3_pcap"
PUBLIC_CACHE = CACHE_DIR / "public_plc_real_v6.npz"

MIN_SITE_LOCAL_ROWS = 150


def _empty() -> np.ndarray:
    return np.zeros((0, len(FEATURE_NAMES_V4)), dtype=np.float32)


def _extract_files(paths: List[Path], max_flows: int = 5000, filter_lan_noise: bool = False) -> np.ndarray:
    parts = []
    for p in paths:
        X, _, _, _ = _safe_extract_pcap(p, max_flows=max_flows, schema_version="v4", filter_lan_noise=filter_lan_noise)
        if len(X):
            parts.append(X.astype(np.float32))
    return np.vstack(parts) if parts else _empty()


def build_public_real_plc_cache(force: bool = False) -> Dict[str, np.ndarray]:
    """Extract and cache strictly disjoint splits of real public PLC PCAPs."""
    if PUBLIC_CACHE.exists() and not force:
        d = np.load(PUBLIC_CACHE, allow_pickle=False)
        return {k: d[k] for k in d.files}

    print("[Public-PLC] Building file/day-disjoint real PLC PCAP cache...")

    # 1. gymgit/s7-pcaps (real S7-300/S7-400 + WinCC + TIA + Snap7)
    # Benign/normal operational/read/HMI/WinCC files split file-disjointly
    gym_dir = PUBLIC_DIR / "gymgit_s7"
    gym_files = sorted(f for f in gym_dir.glob("*.pcapng")) if gym_dir.exists() else []
    gym_download_or_stop = [f for f in gym_files if any(k in f.name.lower() for k in ("download", "stop", "authpassword", "flashled"))]
    gym_ben_files = [f for f in gym_files if f not in gym_download_or_stop]
    # Keep wincc_s400_production split chronologically (it is the largest real S7-400 session)
    s400 = [f for f in gym_ben_files if "s400_production" in f.name.lower()]
    other_gym = [f for f in gym_ben_files if f not in s400]
    gym_tr_l, gym_cal_l, gym_te_l = [], [], []
    if s400:
        Xs4 = _extract_files(s400, max_flows=2000)
        if len(Xs4) >= 6:
            (xtr, _), (xca, _), (xte, _) = _chronological_split(Xs4, np.full(len(Xs4), "Benign", dtype=object), 0.60, 0.20)
            gym_tr_l.append(xtr); gym_cal_l.append(xca); gym_te_l.append(xte)
    for i, f in enumerate(other_gym):
        Xf = _extract_files([f], max_flows=500)
        if not len(Xf):
            continue
        if i % 3 == 0:
            gym_te_l.append(Xf)
        elif i % 3 == 1:
            gym_cal_l.append(Xf)
        else:
            gym_tr_l.append(Xf)
    gym_tr = np.vstack(gym_tr_l) if gym_tr_l else _empty()
    gym_cal = np.vstack(gym_cal_l) if gym_cal_l else _empty()
    gym_te = np.vstack(gym_te_l) if gym_te_l else _empty()
    gym_ood_ops = _extract_files(gym_download_or_stop, max_flows=500)

    # 2. ics_s7_dnp3_pcap/S7 (real S7-1200/1511 HMI/cyclic/status) - strictly file-disjoint
    s7_dir = ICS_S7_DNP3_DIR / "S7"
    s7_files = sorted(f for f in s7_dir.rglob("*") if f.suffix.lower() in (".pcap", ".pcapng")) if s7_dir.exists() else []
    s7_ops = [f for f in s7_files if any(k in f.name.lower() for k in ("download", "fehler", "password"))]
    s7_ben_files = [f for f in s7_files if f not in s7_ops]
    s7_tr_l, s7_cal_l, s7_te_l = [], [], []
    for i, f in enumerate(s7_ben_files):
        Xf = _extract_files([f], max_flows=500)
        if not len(Xf):
            continue
        if i % 3 == 0:
            s7_te_l.append(Xf)
        elif i % 3 == 1:
            s7_cal_l.append(Xf)
        else:
            s7_tr_l.append(Xf)
    s7_tr = np.vstack(s7_tr_l) if s7_tr_l else _empty()
    s7_cal = np.vstack(s7_cal_l) if s7_cal_l else _empty()
    s7_te = np.vstack(s7_te_l) if s7_te_l else _empty()
    s7_ops_arr = _extract_files(s7_ops, max_flows=500)

    # 3. ITI/Combined/Plant1.pcap (real multi-protocol plant, chronological 60/20/20)
    plant1_path = PUBLIC_DIR / "iti_combined" / "Plant1.pcap"
    Xp1 = _extract_files([plant1_path], max_flows=5000) if plant1_path.exists() else _empty()
    if len(Xp1) >= 6:
        (p1_tr, _), (p1_cal, _), (p1_te, _) = _chronological_split(Xp1, np.full(len(Xp1), "Benign", dtype=object), 0.60, 0.20)
    else:
        p1_tr, p1_cal, p1_te = _empty(), _empty(), _empty()

    # 4. ITI/ModbusTCP (real Modbus TCP)
    mb_dir = PUBLIC_DIR / "iti_modbustcp"
    mb_files = sorted(f for f in mb_dir.glob("*.pcap*")) if mb_dir.exists() else []
    Xmb = _extract_files(mb_files, max_flows=5000)
    if len(Xmb) >= 6:
        (mb_tr, _), (mb_cal, _), (mb_te, _) = _chronological_split(Xmb, np.full(len(Xmb), "Benign", dtype=object), 0.60, 0.20)
    else:
        mb_tr, mb_cal, mb_te = _empty(), _empty(), _empty()

    # 5. 4SICS-GeekLounge Day 1 (151020) ONLY -> train/cal. Days 2 (151021) and 3 (151022) NEVER seen!
    p_d1 = list(ICS_S7_DNP3_DIR.rglob("4SICS-GeekLounge-151020.pcap"))
    Xd1 = _extract_files(p_d1, max_flows=6000, filter_lan_noise=True) if p_d1 else _empty()
    if len(Xd1) >= 6:
        (sics_d1_tr, _), (sics_d1_cal, _), _ = _chronological_split(Xd1, np.full(len(Xd1), "Benign", dtype=object), 0.70, 0.30)
    else:
        sics_d1_tr, sics_d1_cal = _empty(), _empty()

    p_d2 = list(ICS_S7_DNP3_DIR.rglob("4SICS-GeekLounge-151021.pcap"))
    sics_d2_te = _extract_files(p_d2, max_flows=5000, filter_lan_noise=True) if p_d2 else _empty()
    p_d3 = list(ICS_S7_DNP3_DIR.rglob("4SICS-GeekLounge-151022.pcap"))
    sics_d3_te = _extract_files(p_d3, max_flows=5000, filter_lan_noise=True) if p_d3 else _empty()

    # 6. ITI/openics EtherNet/IP PLC attack/change PCAPs (unseen OOD multi-protocol test)
    eip_dir = PUBLIC_DIR / "iti_eip"
    eip_attack_files = (
        sorted(
            f for f in eip_dir.glob("*.pcap*")
            if "viewdevicestatus" not in f.name.lower() and "unlock" not in f.name.lower()
        )
        if eip_dir.exists() else []
    )
    eip_ood = _extract_files(eip_attack_files, max_flows=2000)

    bundle = {
        "gym_tr": gym_tr, "gym_cal": gym_cal, "gym_te": gym_te, "gym_ood_ops": gym_ood_ops,
        "s7_tr": s7_tr, "s7_cal": s7_cal, "s7_te": s7_te, "s7_ops": s7_ops_arr,
        "p1_tr": p1_tr, "p1_cal": p1_cal, "p1_te": p1_te,
        "mb_tr": mb_tr, "mb_cal": mb_cal, "mb_te": mb_te,
        "sics_d1_tr": sics_d1_tr, "sics_d1_cal": sics_d1_cal,
        "sics_d2_te": sics_d2_te, "sics_d3_te": sics_d3_te,
        "eip_ood": eip_ood,
    }
    PUBLIC_CACHE.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(PUBLIC_CACHE, **bundle)
    for k, v in bundle.items():
        print(f"  {k:14s}: {len(v):5d} flows")
    return bundle


def _load_pipeline_dir(d: Path):
    norm = Normalizer(); norm.load(d / "normalizer.pkl")
    stat = StatisticalFilter(); stat.load(d / "statistical.pkl")
    clf = AttackClassifier(); clf.load(d / "classifier.pkl")
    ae = AutoencoderDetector(n_features=len(FEATURE_NAMES_V4)); ae.load(d / "autoencoder.pt")
    return norm, stat, clf, ae


def _train_pipeline_v6(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_cal: np.ndarray,
    y_cal: np.ndarray,
    X_ben_tr: np.ndarray,
    X_ben_cal: np.ndarray,
    stat_quantile: float = 99.5,
    ae_quantile: float = 99.0,
) -> Tuple[Normalizer, StatisticalFilter, AttackClassifier, AutoencoderDetector]:
    norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4)
    X_tr_n = norm.fit_transform(X_tr)
    X_cal_n = norm.transform(X_cal)
    X_ben_tr_n = norm.transform(X_ben_tr)
    X_ben_cal_n = norm.transform(X_ben_cal)

    # Fit StatisticalFilter on balanced benign, then calibrate threshold empirically
    # on disjoint balanced benign validation (p99.5) instead of hardcoded 6.5!
    stat = StatisticalFilter(threshold=6.5)
    stat.fit(X_ben_tr_n)
    cal_z = stat.max_z_scores(X_ben_cal_n)
    emp_stat_thr = float(np.percentile(cal_z, stat_quantile))
    stat.threshold = max(6.5, min(emp_stat_thr, 30.0))
    print(f"  [Stat] Empirical p{stat_quantile} threshold = {stat.threshold:.3f} (raw={emp_stat_thr:.3f}, med={np.median(cal_z):.3f})")

    clf = AttackClassifier(confidence_threshold=0.60)
    clf.fit(
        X_tr_n,
        y_tr,
        n_estimators=500,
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
        quantile=ae_quantile,
        hidden_dims=(96, 48, 12),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=16,
    )
    ae.fit(X_ben_tr_n, X_ben_cal_n, epochs=45, batch=256, lr=2e-3)
    print(f"  [AE]   Calibrated p{ae_quantile} threshold = {ae.threshold:.3f}")
    return norm, stat, clf, ae


def _eval_with_guarded_site_local(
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
    if len(X_cal_ben) < MIN_SITE_LOCAL_ROWS:
        return {
            "zero_shot": r_zero,
            "site_local": None,
            "site_local_skipped_reason": f"benign_cal_rows={len(X_cal_ben)} < {MIN_SITE_LOCAL_ROWS} (preventing small-sample variance collapse)",
        }
    Xn_cal = norm.transform(X_cal_ben)
    stat_local = StatisticalFilter(threshold=5.5)
    stat_local.fit(Xn_cal)
    emp_thr = float(np.percentile(stat_local.max_z_scores(Xn_cal), 99.5))
    stat_local.threshold = max(6.0, emp_thr)
    ae_local = copy.deepcopy(ae)
    ae_local.k = 3.5
    ae_local.recalibrate_site_local(Xn_cal)
    r_local = evaluate_domain(f"{name} (Site-Local Calibrated)", X_te, y_te, norm, clf, stat_local, ae_local)
    return {"zero_shot": r_zero, "site_local": r_local}


def main() -> None:
    t_start = time.perf_counter()
    print("=== Building / Loading Datasets for candidate-universal-ics-v6 ===")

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

    (X_b_tr, y_b_tr), (X_b_cal, y_b_cal), (X_b_te, y_b_te) = build_plant_b_cache(force=False)
    (X_d_tr, y_d_tr), (X_d_cal, y_d_cal), (X_d_te, y_d_te) = build_plant_d_cache(force=False)
    (X_edge_tr, y_edge_tr), (X_edge_cal, y_edge_cal), (X_edge_te, y_edge_te) = build_edge_iiotset_cache(force=False)
    (X_qut_tr, y_qut_tr), (X_qut_cal, y_qut_cal), (X_qut_te, y_qut_te) = build_qut_s7comm_cache(force=False)
    (X_cic_tr, y_cic_tr), (X_cic_cal, y_cic_cal), (X_cic_te, y_cic_te) = build_cic_modbus_cache(force=False)
    (X_lem_tr, y_lem_tr), (X_lem_cal, y_lem_cal), (X_lem_te, y_lem_te) = build_lemay_cache(force=False)
    (X_it_tr, y_it_tr), (X_it_cal, y_it_cal), (X_it_te, y_it_te) = load_it_iot_disjoint()

    pub = build_public_real_plc_cache(force=False)

    # Upsample real multi-vendor PLC benign gently so S7-300/400/1200/1511 + Plant1 + ModbusTCP
    # are well represented alongside synthetic/lab S7 and IT/IoT.
    def _ben_xy(X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        return X.astype(np.float32), np.full(len(X), "Benign", dtype=object)

    pub_ben_tr_parts = [p for p in (pub["gym_tr"], pub["s7_tr"], pub["p1_tr"], pub["mb_tr"], pub["sics_d1_tr"]) if len(p)]
    pub_ben_cal_parts = [p for p in (pub["gym_cal"], pub["s7_cal"], pub["p1_cal"], pub["mb_cal"], pub["sics_d1_cal"]) if len(p)]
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

    X_tr = np.vstack([
        X_a_tr, X_a_tr, X_a_tr, Xa_aug,
        X_b_tr, X_b_tr, X_b_tr, X_b_tr, Xb_aug,
        X_d_tr, X_d_tr, X_d_tr, Xd_aug,
        X_pub_tr,
        X_kit_tr_b, X_qut_tr, X_qut_tr, X_qut_tr, X_cic_tr, X_lem_tr, X_lem_tr, X_edge_tr_b, X_it_tr_b,
    ])
    y_tr = np.concatenate([
        y_a_tr, y_a_tr, y_a_tr, ya_aug,
        y_b_tr, y_b_tr, y_b_tr, y_b_tr, yb_aug,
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
            X_kit_tr_b[y_kit_tr_b == "Benign"],
            X_qut_tr[y_qut_tr == "Benign"],
            X_lem_tr[y_lem_tr == "Benign"],
            X_cic_tr[y_cic_tr == "Benign"],
            X_edge_tr_b[y_edge_tr_b == "Benign"],
            pub["sics_d1_tr"],
            np.repeat(pub["gym_tr"], 10, axis=0) if len(pub["gym_tr"]) else _empty(),
            np.repeat(pub["s7_tr"], 15, axis=0) if len(pub["s7_tr"]) else _empty(),
            np.repeat(pub["p1_tr"], 5, axis=0) if len(pub["p1_tr"]) else _empty(),
            np.repeat(pub["mb_tr"], 5, axis=0) if len(pub["mb_tr"]) else _empty(),
        ],
        X_it_tr_b[y_it_tr_b == "Benign"],
        max_per_ics=3000,
        max_it=5000,
    )
    X_ben_cal = _balanced_benign(
        [
            X_a_cal[y_a_cal == "Benign"],
            X_b_cal[y_b_cal == "Benign"],
            X_d_cal[y_d_cal == "Benign"],
            X_kit_cal_b[y_kit_cal_b == "Benign"],
            X_qut_cal[y_qut_cal == "Benign"],
            X_lem_cal[y_lem_cal == "Benign"],
            X_cic_cal[y_cic_cal == "Benign"],
            X_edge_cal_b[y_edge_cal_b == "Benign"],
            pub["sics_d1_cal"],
            np.repeat(pub["gym_cal"], 5, axis=0) if len(pub["gym_cal"]) else _empty(),
            np.repeat(pub["s7_cal"], 5, axis=0) if len(pub["s7_cal"]) else _empty(),
            pub["p1_cal"],
            pub["mb_cal"],
        ],
        X_it_cal_b[y_it_cal_b == "Benign"],
        max_per_ics=1500,
        max_it=2500,
    )

    print(f"\n=== Training candidate-universal-ics-v6 (train={len(X_tr)}, cal={len(X_cal)}, ben_tr={len(X_ben_tr)}, ben_cal={len(X_ben_cal)}) ===")
    norm, stat, clf, ae = _train_pipeline_v6(X_tr, y_tr, X_cal, y_cal, X_ben_tr, X_ben_cal)

    importances = clf.model.feature_importances_
    top_idx = np.argsort(importances)[::-1][:10]
    top_feats = [(FEATURE_NAMES_V4[i], round(float(importances[i]), 4)) for i in top_idx]
    print("Top 10 Features:", top_feats)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    norm.save(OUT_DIR / "normalizer.pkl")
    stat.save(OUT_DIR / "statistical.pkl")
    clf.save(OUT_DIR / "classifier.pkl")
    ae.save(OUT_DIR / "autoencoder.pt")

    # Evaluation suite (compare v5 vs v6 side-by-side on identical splits!)
    eval_sets = [
        ("S7-1500 LevelControl Plant A (Held-Out)", X_a_te, y_a_te),
        ("S7-1500 PickPlace Plant B (Held-Out)", X_b_te, y_b_te),
        ("S7-1500 Warehouse Plant D (Held-Out)", X_d_te, y_d_te),
        ("KIT S7-1512/1516 (Held-Out)", X_kit_te, y_kit_te),
        ("QUT S7comm 2017 (Held-Out)", X_qut_te, y_qut_te),
        ("Lemay Modbus 2016 (Held-Out)", X_lem_te, y_lem_te),
        ("CIC Modbus 2023 ied4c+ext (Held-Out)", X_cic_te, y_cic_te),
        ("Edge-IIoTset (Held-Out)", X_edge_te, y_edge_te),
        ("IT/IoT unified_v4 (Held-Out)", X_it_te, y_it_te),
    ]
    if len(pub["gym_te"]):
        eval_sets.append(("gymgit S7-300/400 WinCC (File-Disjoint Held-Out)", pub["gym_te"], np.full(len(pub["gym_te"]), "Benign", dtype=object)))
    if len(pub["s7_te"]):
        eval_sets.append(("Siemens S7-1200/1511 (File-Disjoint Held-Out)", pub["s7_te"], np.full(len(pub["s7_te"]), "Benign", dtype=object)))
    if len(pub["p1_te"]):
        eval_sets.append(("ITI Plant1 Multi-Protocol (Held-Out)", pub["p1_te"], np.full(len(pub["p1_te"]), "Benign", dtype=object)))
    if len(pub["mb_te"]):
        eval_sets.append(("ITI ModbusTCP (Held-Out)", pub["mb_te"], np.full(len(pub["mb_te"]), "Benign", dtype=object)))
    if len(pub["sics_d2_te"]):
        eval_sets.append(("4SICS-GeekLounge-151021 Day2 (Zero-Shot Unseen)", pub["sics_d2_te"], np.full(len(pub["sics_d2_te"]), "Benign", dtype=object)))
    if len(pub["sics_d3_te"]):
        eval_sets.append(("4SICS-GeekLounge-151022 Day3 (Zero-Shot Unseen)", pub["sics_d3_te"], np.full(len(pub["sics_d3_te"]), "Benign", dtype=object)))
    if len(pub["eip_ood"]):
        eval_sets.append(("ITI EtherNet/IP PLC Attacks (Zero-Shot OOD)", pub["eip_ood"], np.full(len(pub["eip_ood"]), "Actuator_Tampering", dtype=object)))

    v6_results, v5_results = [], []
    has_v5 = (V5_DIR / "artifacts.json").exists()
    v5_pipe = _load_pipeline_dir(V5_DIR) if has_v5 else None

    print("\n=== Side-by-Side Comparison: v5 vs v6 ===")
    for dom_name, Xt, yt in eval_sets:
        r6 = evaluate_domain(dom_name, Xt, yt, norm, clf, stat, ae)
        v6_results.append(r6)
        if v5_pipe is not None:
            r5 = evaluate_domain(dom_name, Xt, yt, v5_pipe[0], v5_pipe[2], v5_pipe[1], v5_pipe[3])
            v5_results.append(r5)
            print(
                f"  {dom_name:48s} | "
                f"v5: F1={r5['pipeline_f1']:.3f} FPR={r5['pipeline_fpr']:.3f} mF1={r5['macro_f1']:.3f} | "
                f"v6: F1={r6['pipeline_f1']:.3f} FPR={r6['pipeline_fpr']:.3f} mF1={r6['macro_f1']:.3f}"
            )
        else:
            print(f"  {dom_name:48s} | v6: F1={r6['pipeline_f1']:.3f} FPR={r6['pipeline_fpr']:.3f} mF1={r6['macro_f1']:.3f}")

    plant_d_site = _eval_with_guarded_site_local("Plant D Held-Out", X_d_te, y_d_te, X_d_cal[y_d_cal == "Benign"], norm, stat, clf, ae)
    plant_b_site = _eval_with_guarded_site_local("Plant B Held-Out", X_b_te, y_b_te, X_b_cal[y_b_cal == "Benign"], norm, stat, clf, ae)

    report = {
        "model": "candidate-universal-ics-v6",
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
        "train_rows": int(len(X_tr)),
        "cal_rows": int(len(X_cal)),
        "stat_threshold_calibrated_p99_5": round(float(stat.threshold), 4),
        "ae_threshold_calibrated_p99": round(float(ae.threshold), 4),
        "top_10_features": top_feats,
        "plant_d_heldout_site_local": plant_d_site,
        "plant_b_heldout_site_local": plant_b_site,
        "evaluations_v6": v6_results,
        "evaluations_v5_same_splits": v5_results,
        "public_plc_counts": {k: int(len(v)) for k, v in pub.items()},
    }
    (OUT_DIR / "universal_v6_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    ds_hashes = {
        "ics_level_control_v2": sha256_file(s7_dir / "ics_cal_v4.npz"),
        "ics_plant_b_pickplace": sha256_file(CACHE_DIR / "plant_b_v4.npz"),
        "ics_plant_d_warehouse": sha256_file(CACHE_DIR / "plant_d_v4.npz"),
        "public_plc_real_v6": sha256_file(PUBLIC_CACHE),
        "kit_s7_attacks": sha256_file(kit_dir / "kit_cal_v4.npz"),
        "qut_s7comm_2017": sha256_file(CACHE_DIR / "qut_s7comm_v4.npz"),
        "lemay_modbus_2016": sha256_file(CACHE_DIR / "lemay_modbus_v4.npz"),
        "cic_modbus_2023": sha256_file(CACHE_DIR / "cic_modbus_2023_v4.npz"),
        "edge_iiotset_pcaps": sha256_file(CACHE_DIR / "edge_iiotset_v4.npz"),
    }
    write_artifact_manifest(
        OUT_DIR,
        dataset_entries=[{"id": k, "sha256": v} for k, v in ds_hashes.items()],
        metrics={"evaluations": v6_results, "v5_comparison": v5_results},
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
            "telemetry_profile": "universal-ics-it-iot-v6",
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
    valid = validate_artifact_bundle(OUT_DIR)
    print(f"\nBundle validation: {valid}")
    print(f"Done in {time.perf_counter() - t_start:.1f}s")


if __name__ == "__main__":
    main()
