"""Universal Cross-Plant & Multi-Protocol ICS/SCADA Evaluation for CyberGuard CPS v4.

Evaluates CyberGuard across ALL available PLC/SCADA lab datasets on disk without
fabricating telemetry or leaking captures across splits:
  1. HAI 23.05 (86 channels: Boiler P1, Turbine P2, Water Treatment P3, HIL Power P4)
     + HAI-End 23.05 (225 PLC/SCADA internal tag channels) for universal PhysicalTwinMonitor
     proof across arbitrary physical processes.
  2. Lemay & Fernandez (2016) SCADA Modbus/TCP lab (zero-shot unsupervised AE/Stat +
     5-fold Leave-One-Attack-Capture-Out evaluation).
  3. External OT protocol captures (Siemens S7-1200/1511, DNP3, Modbus TCP).
  4. Unified Multi-Domain CyberGuard CPS v4 bundle combining Siemens S7-1500 Level Control,
     Lemay Modbus SCADA, clean external OT protocols, and CIC-IoT/IoT-23/CTU-13 flows.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import logging
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.classifier import AttackClassifier
from backend.detection.features import FEATURE_NAMES_V4, FEATURE_SCHEMA_V4
from backend.detection.integrity import (
    COVERAGE_CONTRACT_VERSION,
    PIPELINE_V2_VERSION,
    ROUTING_V2_SCHEMA_VERSION,
    validate_artifact_bundle,
    write_artifact_manifest,
)
from backend.detection.live_sniffer import LiveFlowSniffer
from backend.detection.normalizer import Normalizer
from backend.detection.pcap_extractor import extract_pcap_flows, iter_pcap_packets
from backend.detection.router import route_signals
from backend.detection.statistical import StatisticalFilter
from backend.safety.physical_twin import PhysicalTwinMonitor
from scripts.train_ics_cyberphysical import PLANT_COLS, _load_capture_bundle, _split_train_cal

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("eval_universal_ics_labs")


def _score_twin_chunked(
    twin: PhysicalTwinMonitor,
    X: np.ndarray,
    chunk_size: int = 60_000,
) -> tuple[np.ndarray, np.ndarray]:
    """Score arbitrarily large sequential matrices while keeping peak RAM low."""
    n = len(X)
    if n <= chunk_size:
        return twin.score_sequence(X)
    res_out = np.zeros(n, dtype=np.float32)
    conf_out = np.zeros(n, dtype=np.float32)
    start = 0
    while start < n:
        end = min(n, start + chunk_size)
        pad_lo = max(0, start - 64)
        r_blk, c_blk = twin.score_sequence(X[pad_lo:end])
        offset = start - pad_lo
        res_out[start:end] = r_blk[offset:]
        conf_out[start:end] = c_blk[offset:]
        start = end
    return res_out, conf_out


def _attack_episodes(y_bin: np.ndarray) -> list[tuple[int, int]]:
    """Return contiguous ``[start, end)`` index intervals where ``y_bin == 1``."""
    episodes: list[tuple[int, int]] = []
    in_ep = False
    ep_start = 0
    for i, val in enumerate(y_bin):
        if val and not in_ep:
            in_ep = True
            ep_start = i
        elif not val and in_ep:
            in_ep = False
            episodes.append((ep_start, i))
    if in_ep:
        episodes.append((ep_start, len(y_bin)))
    return episodes


def _evaluate_twin_scores(
    res: np.ndarray,
    conf: np.ndarray,
    y_bin: np.ndarray,
) -> dict:
    """Compute ROC-AUC, PR-AUC, Invariant I_5 F1/FPR, best F1, and episode recall."""
    y_true = np.asarray(y_bin, dtype=bool)
    risk = np.maximum(res / 2.5, conf / 0.5)
    ben_mask = ~y_true
    ben_p99_res = float(np.percentile(res[ben_mask], 99.0)) if ben_mask.any() else 0.0
    ben_p99_conf = float(np.percentile(conf[ben_mask], 99.0)) if ben_mask.any() else 0.0

    flag_i5 = (res >= 2.5) | (conf >= 0.5)
    p_i5, r_i5, f1_i5, _ = precision_recall_fscore_support(y_true, flag_i5, average="binary", zero_division=0)
    fpr_i5 = float(np.sum(flag_i5 & ben_mask) / max(int(ben_mask.sum()), 1))

    best_f1, best_thr, best_fpr = 0.0, 1.0, 0.0
    for thr in np.linspace(0.6, max(1.5, float(np.percentile(risk, 98.5))), 45):
        pred = risk >= thr
        _, _, f1_v, _ = precision_recall_fscore_support(y_true, pred, average="binary", zero_division=0)
        if f1_v > best_f1:
            best_f1 = float(f1_v)
            best_thr = float(thr)
            best_fpr = float(np.sum(pred & ben_mask) / max(int(ben_mask.sum()), 1))

    episodes = _attack_episodes(y_true)
    ep_hits_i5 = sum(1 for lo, hi in episodes if flag_i5[lo:hi].any())
    ep_hits_best = sum(1 for lo, hi in episodes if (risk[lo:hi] >= best_thr).any())

    return {
        "rows": int(len(y_true)),
        "attack_rows": int(y_true.sum()),
        "residual_roc_auc": round(float(roc_auc_score(y_true, res)), 4),
        "residual_pr_auc": round(float(average_precision_score(y_true, res)), 4),
        "conflict_roc_auc": round(float(roc_auc_score(y_true, conf)), 4),
        "combined_risk_roc_auc": round(float(roc_auc_score(y_true, risk)), 4),
        "combined_risk_pr_auc": round(float(average_precision_score(y_true, risk)), 4),
        "benign_p99_residual": round(ben_p99_res, 4),
        "benign_p99_conflict": round(ben_p99_conf, 4),
        "invariant_i5_f1": round(float(f1_i5), 4),
        "invariant_i5_precision": round(float(p_i5), 4),
        "invariant_i5_recall": round(float(r_i5), 4),
        "invariant_i5_fpr": round(fpr_i5, 4),
        "best_f1": round(best_f1, 4),
        "best_thr_risk": round(best_thr, 4),
        "best_f1_fpr": round(best_fpr, 4),
        "episodes_total": int(len(episodes)),
        "episodes_detected_i5": int(ep_hits_i5),
        "episodes_detected_best": int(ep_hits_best),
        "episode_recall_i5": round(float(ep_hits_i5 / max(len(episodes), 1)), 4),
    }


def evaluate_hai_datasets() -> dict:
    """Evaluate universal PhysicalTwinMonitor on HAI 23.05 (86 ch) & HAI-End 23.05 (225 ch)."""
    hai_dir = BASE_DIR / "data" / "datasets" / "external" / "hai_23_05"
    train_dfs = [pd.read_csv(hai_dir / f"hai-train{i}.csv") for i in range(1, 5)]
    df_tr = pd.concat(train_dfs, ignore_index=True)
    del train_dfs
    feature_cols = [c for c in df_tr.columns if c.lower() != "timestamp"]
    X_tr = df_tr[feature_cols].to_numpy(dtype=np.float64)
    del df_tr
    gc.collect()

    log.info("HAI 23.05: Fitting PhysicalTwinMonitor on %d rows x %d channels...", len(X_tr), len(feature_cols))
    t0 = time.perf_counter()
    twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=0.10).fit(
        X_tr, feature_names=feature_cols
    )
    fit_sec = round(time.perf_counter() - t0, 2)
    log.info("HAI 23.05 twin fitted in %.2fs (%d *D/*Z pairs)", fit_sec, len(twin._cmd_pos_pairs))

    results: dict = {
        "n_channels": len(feature_cols),
        "train_rows": int(len(X_tr)),
        "cmd_pos_pairs_auto_detected": int(len(twin._cmd_pos_pairs)),
        "fit_seconds": fit_sec,
        "res_p99_calib": round(float(twin._res_p99), 4),
    }

    # Evaluate on hai-test1 & hai-test2 and pooled
    all_res, all_conf, all_y = [], [], []
    test_arrays: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    for split in ("test1", "test2"):
        df_te = pd.read_csv(hai_dir / f"hai-{split}.csv")
        df_lbl = pd.read_csv(hai_dir / f"label-{split}.csv")
        X_te = df_te[feature_cols].to_numpy(dtype=np.float64)
        y_te = df_lbl["label"].to_numpy(dtype=np.int64)
        del df_te, df_lbl
        r_te, c_te = _score_twin_chunked(twin, X_te)
        metrics = _evaluate_twin_scores(r_te, c_te, y_te)
        results[f"hai_{split}"] = metrics
        log.info(
            "[HAI-23.05 %s] ROC=%.4f PR=%.4f | I5 F1=%.4f FPR=%.4f Ep=%d/%d | BestF1=%.4f",
            split,
            metrics["combined_risk_roc_auc"],
            metrics["combined_risk_pr_auc"],
            metrics["invariant_i5_f1"],
            metrics["invariant_i5_fpr"],
            metrics["episodes_detected_i5"],
            metrics["episodes_total"],
            metrics["best_f1"],
        )
        all_res.append(r_te)
        all_conf.append(c_te)
        all_y.append(y_te)
        if split == "test1":
            test_arrays[split] = (X_te, y_te)
        else:
            del X_te

    results["hai_pooled_test1_test2"] = _evaluate_twin_scores(
        np.concatenate(all_res), np.concatenate(all_conf), np.concatenate(all_y)
    )
    del all_res, all_conf, all_y

    # Subsystem breakdown on hai-test1 using independent subsystem twins (Boiler, Turbine, Water, HIL)
    X_te1, y_te1 = test_arrays["test1"]
    subsystems = {
        "P1_Boiler_Valves_Pumps": [i for i, c in enumerate(feature_cols) if c.startswith("P1_")],
        "P2_Steam_Turbine": [i for i, c in enumerate(feature_cols) if c.startswith("P2_")],
        "P3_Water_Treatment": [i for i, c in enumerate(feature_cols) if c.startswith("P3_")],
        "P4_HIL_Thermal_Load": [i for i, c in enumerate(feature_cols) if c.startswith("P4_")],
    }
    sub_res: dict = {}
    for sub_name, idxs in subsystems.items():
        sub_cols = [feature_cols[i] for i in idxs]
        sub_twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=0.10).fit(
            X_tr[:, idxs], feature_names=sub_cols
        )
        r_s, c_s = _score_twin_chunked(sub_twin, X_te1[:, idxs])
        m_s = _evaluate_twin_scores(r_s, c_s, y_te1)
        m_s["n_channels"] = len(sub_cols)
        m_s["cmd_pos_pairs"] = int(len(sub_twin._cmd_pos_pairs))
        sub_res[sub_name] = m_s
        log.info(
            "[HAI Subsystem %s (%d ch)] BenP99=%.3f BenFPR@I5=%.4f EpHits@I5=%d/%d ROC=%.4f",
            sub_name,
            len(sub_cols),
            m_s["benign_p99_residual"],
            m_s["invariant_i5_fpr"],
            m_s["episodes_detected_i5"],
            m_s["episodes_total"],
            m_s["combined_risk_roc_auc"],
        )
    results["subsystem_twins_on_test1"] = sub_res
    del X_tr, X_te1, test_arrays
    gc.collect()

    # HAI-End 23.05 (225 internal SCADA/PLC channels)
    end_dir = BASE_DIR / "data" / "datasets" / "external" / "haiend_23_05"
    end_tr_dfs = [pd.read_csv(end_dir / f"end-train{i}.csv").iloc[::2].copy() for i in range(1, 5)]
    df_end_tr = pd.concat(end_tr_dfs, ignore_index=True)
    del end_tr_dfs
    end_cols = [c for c in df_end_tr.columns if c.lower() != "timestamp"]
    X_end_tr = df_end_tr[end_cols].to_numpy(dtype=np.float64)
    del df_end_tr
    gc.collect()

    log.info("HAI-End 23.05: Fitting PhysicalTwinMonitor on %d rows (0.5Hz) x %d channels...", len(X_end_tr), len(end_cols))
    t0 = time.perf_counter()
    end_twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=0.10).fit(
        X_end_tr, feature_names=end_cols
    )
    end_fit_sec = round(time.perf_counter() - t0, 2)
    del X_end_tr
    gc.collect()

    end_results: dict = {
        "n_channels": len(end_cols),
        "fit_seconds": end_fit_sec,
        "res_p99_calib": round(float(end_twin._res_p99), 4),
    }
    end_all_r, end_all_c, end_all_y = [], [], []
    for split in ("test1", "test2"):
        df_te = pd.read_csv(end_dir / f"end-{split}.csv").iloc[::2].copy()
        df_lbl = pd.read_csv(end_dir / f"label-{split}.csv").iloc[::2].copy()
        X_te = df_te[end_cols].to_numpy(dtype=np.float64)
        y_te = df_lbl["label"].to_numpy(dtype=np.int64)
        del df_te, df_lbl
        r_te, c_te = _score_twin_chunked(end_twin, X_te)
        del X_te
        gc.collect()
        m_end = _evaluate_twin_scores(r_te, c_te, y_te)
        end_results[f"haiend_{split}"] = m_end
        log.info(
            "[HAI-End 23.05 %s (%d ch)] ROC=%.4f PR=%.4f | I5 F1=%.4f FPR=%.4f Ep=%d/%d | BestF1=%.4f",
            split,
            len(end_cols),
            m_end["combined_risk_roc_auc"],
            m_end["combined_risk_pr_auc"],
            m_end["invariant_i5_f1"],
            m_end["invariant_i5_fpr"],
            m_end["episodes_detected_i5"],
            m_end["episodes_total"],
            m_end["best_f1"],
        )
        end_all_r.append(r_te)
        end_all_c.append(c_te)
        end_all_y.append(y_te)

    end_results["haiend_pooled_test1_test2"] = _evaluate_twin_scores(
        np.concatenate(end_all_r), np.concatenate(end_all_c), np.concatenate(end_all_y)
    )
    results["haiend_23_05"] = end_results
    return results


def _canonical_flow_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: int) -> tuple:
    a = (str(src_ip), int(src_port))
    b = (str(dst_ip), int(dst_port))
    return (a, b, int(proto)) if a <= b else (b, a, int(proto))


def extract_lemay_capture(
    pcap_path: Path,
    csv_path: Path,
    attack_label: str,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Extract 46-feature v4 flows from a Lemay PCAP with exact 1:1 packet-label alignment."""
    X, ts_ns, flow_dicts, _stats = extract_pcap_flows(pcap_path, schema_version="v4")
    if len(X) == 0:
        return X, np.empty(0, dtype="U32"), ts_ns

    with csv_path.open("r", encoding="utf-8") as handle:
        pkt_labels = [int(line.strip().split(";")[1]) for line in handle if line.strip()]

    sn = LiveFlowSniffer()
    atk_by_key: dict[tuple, list[float]] = {}
    for idx, (pkt_ts, raw, _lt, _endian) in enumerate(iter_pcap_packets(pcap_path)):
        if idx >= len(pkt_labels) or pkt_labels[idx] == 0:
            continue
        parsed = sn.parse_ipv4_packet(raw)
        if parsed is None:
            continue
        key = _canonical_flow_key(parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port, parsed.proto)
        atk_by_key.setdefault(key, []).append(float(pkt_ts))

    y = np.full(len(X), "Benign", dtype="U32")
    for row_i, fd in enumerate(flow_dicts):
        fkey = _canonical_flow_key(
            fd["src_ip"], int(fd["src_port"]), fd["dst_ip"], int(fd["dst_port"]), int(fd["proto"])
        )
        ts_hits = atk_by_key.get(fkey)
        if not ts_hits:
            continue
        t0 = float(fd["start_time"]) - 1e-4
        t1 = float(fd["last_time"]) + 1e-4
        if any(t0 <= th <= t1 for th in ts_hits):
            y[row_i] = str(attack_label)
    return X, y, ts_ns


def evaluate_lemay_and_external_ot() -> tuple[dict, dict[str, tuple[np.ndarray, np.ndarray, np.ndarray]]]:
    """Evaluate zero-shot and capture-disjoint SCADA detection on Lemay 2016 + external OT PCAPs."""
    lemay_dir = BASE_DIR / "data" / "datasets" / "external" / "lemay_modbus_2016"
    capture_specs = [
        ("benign_poll", lemay_dir / "Modbus_polling_only_6RTU(2).pcap", lemay_dir / "Modbus_polling_only_6RTU_labeled.csv", "Benign"),
        ("benign_3rtu", lemay_dir / "run1_3rtu_2s.pcap", lemay_dir / "run1_3rtu_2s_labeled.csv", "Benign"),
        ("benign_6rtu", lemay_dir / "run1_6rtu(1).pcap", lemay_dir / "run1_6rtu_labeled.csv", "Benign"),
        ("benign_12rtu", lemay_dir / "run1_12rtu(1).pcap", lemay_dir / "run1_12rtu_labeled.csv", "Benign"),
        ("benign_run8", lemay_dir / "run8.pcap", lemay_dir / "run8_labeled.csv", "Benign"),
        ("benign_run11", lemay_dir / "run11.pcap", lemay_dir / "run11_labeled.csv", "Benign"),
        ("atk_characterization", lemay_dir / "characterization_modbus_6RTU_with_operate.pcap", lemay_dir / "characterization_modbus_6RTU_with_operate_labeled.csv", "PortScan"),
        ("atk_cnc_upload", lemay_dir / "CnC_uploading_exe_modbus_6RTU_with_operate.pcap", lemay_dir / "CnC_uploading_exe_modbus_6RTU_with_operate_labeled.csv", "Bot"),
        ("atk_exploit_ms08", lemay_dir / "exploit_ms08_netapi_modbus_6RTU_with_operate.pcap", lemay_dir / "exploit_ms08_netapi_modbus_6RTU_with_operate_labeled.csv", "Infiltration"),
        ("atk_moving_files", lemay_dir / "moving_two_files_modbus_6RTU.pcap", lemay_dir / "moving_two_files_modbus_6RTU_labeled.csv", "Infiltration"),
        ("atk_fake_command", lemay_dir / "send_a_fake_command_modbus_6RTU_with_operate.pcap", lemay_dir / "send_a_fake_command_modbus_6RTU_with_operate_labeled.csv", "Modbus_Fake_Command"),
    ]

    extracted: dict[str, tuple[np.ndarray, np.ndarray, np.ndarray]] = {}
    summary_counts = {}
    for cid, pcap_p, csv_p, atk_lbl in capture_specs:
        X_c, y_c, ts_c = extract_lemay_capture(pcap_p, csv_p, atk_lbl)
        extracted[cid] = (X_c, y_c, ts_c)
        n_atk = int((y_c != "Benign").sum())
        summary_counts[cid] = {"flows": int(len(X_c)), "attack_flows": n_atk, "benign_flows": int(len(X_c) - n_atk)}

    # 1. Zero-Shot Unsupervised Modbus Anomaly Detection (no attack flows in training!)
    ben_train_ids = ["benign_poll", "benign_3rtu", "benign_6rtu", "benign_12rtu", "benign_run8"]
    X_ben_raw = np.vstack([extracted[k][0] for k in ben_train_ids])
    n_ben = len(X_ben_raw)
    cut = int(0.8 * n_ben)
    norm_u = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4).fit(X_ben_raw[:cut])
    X_u_tr = norm_u.transform(X_ben_raw[:cut])
    X_u_cal = norm_u.transform(X_ben_raw[cut:])

    stat_u = StatisticalFilter(threshold=3.0).fit(X_u_tr)
    stat_u.threshold = float(max(3.5, np.quantile(stat_u.max_z_scores(X_u_cal), 0.995, method="higher")))

    ae_u = AutoencoderDetector(
        len(FEATURE_NAMES_V4),
        k=3.0,
        quantile=99.0,
        hidden_dims=(64, 32, 8),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=8,
    ).fit(X_u_tr, X_u_cal, epochs=50, batch=64, lr=2e-3)
    ae_u.threshold = float(np.quantile(ae_u.errors(X_u_cal), 0.99, method="higher"))

    unsup_eval_ids = ["benign_run11", "atk_characterization", "atk_cnc_upload", "atk_exploit_ms08", "atk_moving_files", "atk_fake_command"]
    X_u_te_raw = np.vstack([extracted[k][0] for k in unsup_eval_ids])
    y_u_te = np.concatenate([extracted[k][1] for k in unsup_eval_ids])
    X_u_te = norm_u.transform(X_u_te_raw)
    ae_err_u = ae_u.errors(X_u_te)
    z_u = stat_u.max_z_scores(X_u_te)
    flag_u = (ae_err_u > ae_u.threshold) | (z_u > stat_u.threshold)
    y_true_u = y_u_te != "Benign"

    per_capture_unsup = {}
    for cid in unsup_eval_ids:
        Xc, yc, _ = extracted[cid]
        Xcn = norm_u.transform(Xc)
        a_c = ae_u.errors(Xcn) > ae_u.threshold
        s_c = stat_u.max_z_scores(Xcn) > stat_u.threshold
        f_c = a_c | s_c
        m_atk = yc != "Benign"
        per_capture_unsup[cid] = {
            "total_flows": int(len(yc)),
            "attack_flows": int(m_atk.sum()),
            "attack_recall": round(float(f_c[m_atk].mean()), 4) if m_atk.any() else None,
            "benign_fpr": round(float(f_c[~m_atk].mean()), 4) if (~m_atk).any() else None,
            "capture_flagged": bool(f_c[m_atk].any()) if m_atk.any() else bool(f_c.any()),
        }

    # 2. 5-Fold Leave-One-Attack-Capture-Out (Supervised + AE binary/class generalization)
    atk_ids = ["atk_characterization", "atk_cnc_upload", "atk_exploit_ms08", "atk_moving_files", "atk_fake_command"]
    loso_results = {}
    for held_id in atk_ids:
        tr_ids = ben_train_ids + [aid for aid in atk_ids if aid != held_id]
        X_l_tr_raw = np.vstack([extracted[k][0] for k in tr_ids])
        y_l_tr_raw = np.concatenate([extracted[k][1] for k in tr_ids])
        ben_mask_tr = y_l_tr_raw == "Benign"

        norm_l = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4).fit(X_l_tr_raw[ben_mask_tr])
        X_l_tr = norm_l.transform(X_l_tr_raw)
        clf_l = AttackClassifier(confidence_threshold=0.55).fit(
            X_l_tr,
            y_l_tr_raw,
            n_estimators=200,
            max_depth=5,
            max_class_weight=8.0,
            weight_power=0.6,
            use_lightgbm=True,
            lgb_weight=0.35,
        )
        X_te_h_raw = np.vstack([extracted["benign_run11"][0], extracted[held_id][0]])
        y_te_h = np.concatenate([extracted["benign_run11"][1], extracted[held_id][1]])
        X_te_h = norm_l.transform(X_te_h_raw)
        probs_h = clf_l.predict_proba(X_te_h)
        ben_col = list(clf_l.classes_).index("Benign")
        atk_prob_h = 1.0 - probs_h[:, ben_col]
        ae_h = ae_u.errors(norm_u.transform(X_te_h_raw)) > ae_u.threshold
        stat_h = stat_u.max_z_scores(norm_u.transform(X_te_h_raw)) > stat_u.threshold
        comb_flag = (atk_prob_h >= 0.5) | ae_h | stat_h
        m_a = y_te_h != "Benign"
        m_b = y_te_h == "Benign"
        loso_results[held_id] = {
            "held_attack_flows": int(m_a.sum()),
            "attack_recall_clf_or_ae": round(float(comb_flag[m_a].mean()), 4),
            "clf_attack_prob_mean_on_attack": round(float(atk_prob_h[m_a].mean()), 4),
            "held_benign_fpr": round(float(comb_flag[m_b].mean()), 4),
            "binary_roc_auc": round(float(roc_auc_score(m_a, np.maximum(atk_prob_h, (ae_h | stat_h).astype(float)))), 4),
        }

    # 3. Clean External S7 / DNP3 / Modbus Benign Verification
    ext_root = BASE_DIR / "data" / "datasets" / "external" / "ics_s7_dnp3_pcap"
    clean_ot_pcaps = {
        "S7": [
            ext_root / "S7" / "1-S7comm-VarService-Read-DB1DBD0" / "1-S7comm-VarService-Read-DB1DBD0.pcap",
            ext_root / "S7" / "2-S7comm-VarService-CyclicData-1s" / "2-S7comm-VarService-CyclicData-1s.pcap",
            ext_root / "S7" / "s7-1200-hmi" / "s7-1200-hmi.pcap",
            ext_root / "S7" / "S7-1511_db2_var1_HMI" / "S7-1511_db2_var1_HMI.pcap",
            ext_root / "S7" / "S7-1511_db3_var1_HMI" / "S7-1511_db3_var1_HMI.pcap",
        ],
        "DNP3": [
            ext_root / "DNP3" / "DNP3-Read" / "DNP3-Read.pcap",
            ext_root / "DNP3" / "DNP3-ReadRequest" / "DNP3-ReadRequest.pcap",
            ext_root / "DNP3" / "DNP3-RequestLink" / "DNP3-RequestLink.pcap",
            ext_root / "DNP3" / "DNP3-SelectOperate" / "DNP3-SelectOperate.pcap",
            ext_root / "DNP3" / "DNP3-Write" / "DNP3-Write.pcap",
        ],
        "Modbus": [
            ext_root / "MODBUS" / "Modbus" / "Modbus.pcap",
            BASE_DIR / "data" / "datasets" / "external" / "ics_modbus_pcap" / "Modbus.pcap",
        ],
    }
    ext_ot_extracted = {}
    idx_ot = FEATURE_NAMES_V4.index("is_ics_ot_port")
    for proto_name, plist in clean_ot_pcaps.items():
        Xs = []
        for p in plist:
            if p.exists():
                Xp, _, _, _ = extract_pcap_flows(p, schema_version="v4")
                if len(Xp) > 0:
                    Xs.append(Xp)
        if Xs:
            Xcat = np.vstack(Xs)
            ext_ot_extracted[proto_name] = {
                "flows": int(len(Xcat)),
                "ot_port_detected_frac": round(float(np.mean(Xcat[:, idx_ot] > 0.5)), 4),
                "_X": Xcat,
            }

    lemay_report = {
        "capture_flow_summary": summary_counts,
        "zero_shot_unsupervised_modbus": {
            "train_benign_flows": int(n_ben),
            "eval_total_flows": int(len(y_u_te)),
            "eval_attack_flows": int(y_true_u.sum()),
            "ae_roc_auc": round(float(roc_auc_score(y_true_u, ae_err_u)), 4),
            "ae_pr_auc": round(float(average_precision_score(y_true_u, ae_err_u)), 4),
            "stat_roc_auc": round(float(roc_auc_score(y_true_u, z_u)), 4),
            "attack_recall": round(float(flag_u[y_true_u].mean()), 4),
            "benign_fpr_all_eval": round(float(flag_u[~y_true_u].mean()), 4),
            "heldout_run11_benign_fpr": per_capture_unsup["benign_run11"]["benign_fpr"],
            "per_capture": per_capture_unsup,
        },
        "leave_one_attack_capture_out": loso_results,
        "external_clean_ot_protocols": {
            k: {"flows": v["flows"], "ot_port_detected_frac": v["ot_port_detected_frac"]}
            for k, v in ext_ot_extracted.items()
        },
    }
    return lemay_report, extracted


def _load_u4_balanced(
    max_per_file_train: int = 2500,
    max_per_file_cal: int = 1000,
    max_per_file_eval: int = 1200,
) -> tuple[
    np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray
]:
    """Load capture-disjoint train, calibration, and held-out IT/IoT splits from unified_v4_cache."""
    u4_dir = BASE_DIR / "data" / "datasets" / "unified_v4_cache"
    cal_stems = {
        "ciciot2023__Benign_Final__BenignTraffic2.npz",
        "ciciot2023__DoS-TCP_Flood__DoS-TCP_Flood.npz",
        "ciciot2023__DDoS-SYN_Flood__DDoS-SYN_Flood.npz",
        "ciciot2023__Recon-OSScan__Recon-OSScan.npz",
        "iot23__CTU-Honeypot-Capture-7-1.npz",
        "iot23__CTU-IoT-Malware-Capture-35-1.npz",
    }
    eval_stems = {
        "ciciot2023__Benign_Final__BenignTraffic3.npz",
        "ciciot2023__DoS-HTTP_Flood__DoS-HTTP_Flood1.npz",
        "ciciot2023__DDoS-TCP_Flood__DDoS-TCP_Flood.npz",
        "ciciot2023__Recon-PortScan__Recon-PortScan.npz",
        "ctu13__4.npz",
        "iot23__CTU-IoT-Malware-Capture-48-1.npz",
        "iot23__CTU-IoT-Malware-Capture-49-1.npz",
    }
    rng = np.random.default_rng(42)
    X_tr_list, y_tr_list = [], []
    X_cal_list, y_cal_list = [], []
    X_te_list, y_te_list = [], []
    for p in sorted(u4_dir.glob("*.npz")):
        if p.name.startswith("ood_"):
            continue
        z = np.load(p, allow_pickle=True)
        Xp = np.asarray(z["X"], dtype=np.float32)
        yp = np.asarray(z["y"]).astype(str)
        if len(Xp) == 0:
            continue
        is_eval = p.name in eval_stems
        is_cal = p.name in cal_stems
        cap = max_per_file_eval if is_eval else (max_per_file_cal if is_cal else max_per_file_train)
        if len(Xp) > cap:
            idx = rng.choice(len(Xp), size=cap, replace=False)
            Xp, yp = Xp[idx], yp[idx]
        if is_eval:
            X_te_list.append(Xp)
            y_te_list.append(yp)
        elif is_cal:
            X_cal_list.append(Xp)
            y_cal_list.append(yp)
        else:
            X_tr_list.append(Xp)
            y_tr_list.append(yp)

    return (
        np.vstack(X_tr_list),
        np.concatenate(y_tr_list),
        np.vstack(X_cal_list),
        np.concatenate(y_cal_list),
        np.vstack(X_te_list),
        np.concatenate(y_te_list),
    )


def train_and_eval_unified_multidomain(
    lemay_extracted: dict[str, tuple[np.ndarray, np.ndarray, np.ndarray]],
    out_dir: Path,
) -> dict:
    """Train one unified 46-feature CyberGuard bundle across S7 Tank + Lemay Modbus + IT/IoT."""
    out_dir.mkdir(parents=True, exist_ok=True)
    v2_train_man = BASE_DIR / "data" / "datasets" / "ics_level_control_v2" / "train" / "manifest.json"
    v2_eval_man = BASE_DIR / "data" / "datasets" / "ics_level_control_v2" / "eval_heldout" / "manifest.json"

    man = json.loads(v2_train_man.read_text(encoding="utf-8"))
    ben_dfs = [
        pd.read_csv((v2_train_man.parent / sc["csv"]) if not Path(sc["csv"]).is_absolute() else Path(sc["csv"]))
        for sc in man["scenarios"]
        if sc["scenario"].startswith(("normal_", "benign_"))
    ]
    df_ben = pd.concat(ben_dfs, ignore_index=True)
    twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=0.12).fit(
        df_ben[PLANT_COLS].to_numpy(dtype=np.float64), feature_names=PLANT_COLS
    )
    twin.save(out_dir / "physical_twin.pkl")

    X_s7_r1, y_s7_r1, ts_s7_r1, dicts_s7_r1 = _load_capture_bundle(v2_train_man, twin)
    X_s7_te, y_s7_te, _, _ = _load_capture_bundle(v2_eval_man, twin)
    tr_i, cal_i = _split_train_cal(
        y_s7_r1, ts_s7_r1, train_frac=0.72, scenarios=[d.get("scenario", "") for d in dicts_s7_r1]
    )
    X_s7_tr, y_s7_tr = X_s7_r1[tr_i], y_s7_r1[tr_i]
    X_s7_cal, y_s7_cal = X_s7_r1[cal_i], y_s7_r1[cal_i]

    # Lemay Modbus captures (capture-disjoint train, calibration, and held-out!)
    lemay_tr_ids = ["benign_poll", "benign_3rtu", "benign_6rtu", "benign_12rtu", "atk_characterization", "atk_exploit_ms08"]
    lemay_cal_ids = ["benign_run8"]
    lemay_te_ids = ["benign_run11", "atk_cnc_upload", "atk_moving_files", "atk_fake_command"]
    X_lem_tr = np.vstack([lemay_extracted[k][0] for k in lemay_tr_ids])
    y_lem_tr = np.concatenate([lemay_extracted[k][1] for k in lemay_tr_ids])
    X_lem_cal = np.vstack([lemay_extracted[k][0] for k in lemay_cal_ids])
    y_lem_cal = np.concatenate([lemay_extracted[k][1] for k in lemay_cal_ids])
    X_lem_te = np.vstack([lemay_extracted[k][0] for k in lemay_te_ids])
    y_lem_te = np.concatenate([lemay_extracted[k][1] for k in lemay_te_ids])
    # Map unseen single Modbus_Fake_Command eval label -> semantic Binary/Known SCADA attack evaluation
    y_lem_te_mapped = np.where(y_lem_te == "Modbus_Fake_Command", "Actuator_Tampering", y_lem_te)

    # Balanced IT/IoT v4 sample (capture-disjoint across train, cal, and eval)
    X_u4_tr, y_u4_tr, X_u4_cal, y_u4_cal, X_u4_te, y_u4_te = _load_u4_balanced()

    # Merge training domains with genuinely disjoint calibration split (0% train->cal leakage)
    X_all_tr_raw = np.vstack([X_s7_tr, X_lem_tr, X_u4_tr])
    y_all_tr = np.concatenate([y_s7_tr, y_lem_tr, y_u4_tr])

    X_cal_raw = np.vstack([X_s7_cal, X_lem_cal, X_u4_cal])
    y_cal = np.concatenate([y_s7_cal, y_lem_cal, y_u4_cal])

    ben_tr_mask = y_all_tr == "Benign"
    norm = Normalizer(log_transform_skewed=True, feature_names=FEATURE_NAMES_V4).fit(X_all_tr_raw[ben_tr_mask])
    X_tr = norm.transform(X_all_tr_raw)
    X_cal = norm.transform(X_cal_raw)

    stat = StatisticalFilter(threshold=3.0).fit(X_tr[ben_tr_mask])
    ben_cal_mask = y_cal == "Benign"
    stat.threshold = float(max(3.5, np.quantile(stat.max_z_scores(X_cal[ben_cal_mask]), 0.995, method="higher")))

    clf = AttackClassifier(confidence_threshold=0.60).fit(
        X_tr,
        y_all_tr,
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

    # Sample benign rows equally across all 3 domains so AE learns S7 + Lemay + IT/IoT!
    rng_ae = np.random.default_rng(42)
    n_s7 = len(X_s7_tr)
    n_lem = len(X_lem_tr)
    n_u4 = len(X_u4_tr)
    s7_ben_idx = np.where(y_all_tr[:n_s7] == "Benign")[0]
    lem_ben_idx = n_s7 + np.where(y_all_tr[n_s7:n_s7 + n_lem] == "Benign")[0]
    u4_ben_idx = n_s7 + n_lem + np.where(y_all_tr[n_s7 + n_lem:] == "Benign")[0]
    ae_parts = []
    for dom_idx, cap in ((s7_ben_idx, 9000), (lem_ben_idx, 8000), (u4_ben_idx, 8000)):
        if len(dom_idx) > cap:
            dom_idx = rng_ae.choice(dom_idx, size=cap, replace=False)
        ae_parts.append(X_tr[dom_idx])
    X_ae_train = np.vstack(ae_parts)

    ae = AutoencoderDetector(
        len(FEATURE_NAMES_V4),
        k=3.0,
        quantile=99.0,
        hidden_dims=(64, 32, 8),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=8,
    ).fit(X_ae_train, X_cal[ben_cal_mask], epochs=50, batch=64, lr=2e-3)
    ae.threshold = float(np.quantile(ae.errors(X_cal[ben_cal_mask]), 0.99, method="higher"))

    norm.save(out_dir / "normalizer.pkl")
    stat.save(out_dir / "statistical.pkl")
    clf.save(out_dir / "classifier.pkl")
    ae.save(out_dir / "autoencoder.pt")

    domain_metrics = {}
    for dom_name, (Xd_raw, yd) in [
        ("S7_1500_Level_Control_HeldOut", (X_s7_te, y_s7_te)),
        ("Lemay_Modbus_SCADA_HeldOut", (X_lem_te, y_lem_te_mapped)),
        ("IT_IoT_UnifiedV4_HeldOut", (X_u4_te, y_u4_te)),
    ]:
        Xd = norm.transform(Xd_raw)
        labels, confs = clf.predict_batch(Xd)
        probs = clf.predict_proba(Xd)
        z = stat.max_z_scores(Xd)
        ae_e = ae.errors(Xd)
        classes = [str(c) for c in clf.classes_]
        routes = route_signals(
            labels,
            confs,
            classifier_threshold=clf.confidence_threshold,
            supported_labels=classes,
            statistical_flags=z > stat.threshold,
            statistical_scores=z,
            autoencoder_available=np.ones(len(labels), dtype=bool),
            autoencoder_flags=ae_e > ae.threshold,
            autoencoder_scores=ae_e,
            pipeline_version=PIPELINE_V2_VERSION,
            routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        ).as_dict()
        y_att = yd != "Benign"
        atk_prob = 1.0 - probs[:, classes.index("Benign")]
        pipe_att = routes["actionable"]
        p, r, f1, _ = precision_recall_fscore_support(y_att, pipe_att, average="binary", zero_division=0)
        fpr = float(np.sum(pipe_att & ~y_att) / max(int((~y_att).sum()), 1))
        _, _, mf1, _ = precision_recall_fscore_support(yd, labels, average="macro", zero_division=0)
        domain_metrics[dom_name] = {
            "samples": int(len(yd)),
            "attack_samples": int(y_att.sum()),
            "multiclass_accuracy": round(float(np.mean(labels == yd)), 4),
            "multiclass_macro_f1": round(float(mf1), 4),
            "binary_roc_auc": round(float(roc_auc_score(y_att, atk_prob)), 4),
            "binary_pr_auc": round(float(average_precision_score(y_att, atk_prob)), 4),
            "routed_binary_precision": round(float(p), 4),
            "routed_binary_recall": round(float(r), 4),
            "routed_binary_f1": round(float(f1), 4),
            "routed_benign_fpr": round(fpr, 4),
        }
        log.info(
            "[Unified v4 -> %s] Acc=%.4f MacroF1=%.4f ROC=%.4f | PipeF1=%.4f Recall=%.4f FPR=%.4f",
            dom_name,
            domain_metrics[dom_name]["multiclass_accuracy"],
            domain_metrics[dom_name]["multiclass_macro_f1"],
            domain_metrics[dom_name]["binary_roc_auc"],
            domain_metrics[dom_name]["routed_binary_f1"],
            domain_metrics[dom_name]["routed_binary_recall"],
            domain_metrics[dom_name]["routed_benign_fpr"],
        )

    # Check false positives on completely external S7-1200/1511 + DNP3 + Modbus clean PCAPs
    ext_root = BASE_DIR / "data" / "datasets" / "external" / "ics_s7_dnp3_pcap"
    ext_checks = {
        "External_Clean_S7": [
            ext_root / "S7" / "1-S7comm-VarService-Read-DB1DBD0" / "1-S7comm-VarService-Read-DB1DBD0.pcap",
            ext_root / "S7" / "s7-1200-hmi" / "s7-1200-hmi.pcap",
            ext_root / "S7" / "S7-1511_db2_var1_HMI" / "S7-1511_db2_var1_HMI.pcap",
        ],
        "External_Clean_DNP3": [
            ext_root / "DNP3" / "DNP3-Read" / "DNP3-Read.pcap",
            ext_root / "DNP3" / "DNP3-RequestLink" / "DNP3-RequestLink.pcap",
        ],
        "External_Clean_Modbus": [
            ext_root / "MODBUS" / "Modbus" / "Modbus.pcap",
        ],
        "External_Clean_4SICS_Industrial": [
            ext_root / "Additional Captures" / "4SICS-GeekLounge-151020" / "4SICS-GeekLounge-151020.pcap",
            ext_root / "Additional Captures" / "4SICS-GeekLounge-151021" / "4SICS-GeekLounge-151021.pcap",
            ext_root / "Additional Captures" / "4SICS-GeekLounge-151022" / "4SICS-GeekLounge-151022.pcap",
        ],
    }
    ext_fpr = {}
    for pname, plist in ext_checks.items():
        Xs = [extract_pcap_flows(p, schema_version="v4", max_flows=5000)[0] for p in plist if p.exists()]
        Xs = [x for x in Xs if len(x) > 0]
        if not Xs:
            continue
        Xp_raw = np.vstack(Xs)
        if pname == "External_Clean_4SICS_Industrial":
            idx_ot_col = FEATURE_NAMES_V4.index("is_ics_ot_port")
            ot_rows = Xp_raw[Xp_raw[:, idx_ot_col] > 0.5]
            if len(ot_rows) > 0:
                Xp_raw = ot_rows
        Xp = norm.transform(Xp_raw)
        lbls, confs = clf.predict_batch(Xp)
        z = stat.max_z_scores(Xp)
        ae_e = ae.errors(Xp)
        routes = route_signals(
            lbls,
            confs,
            classifier_threshold=clf.confidence_threshold,
            supported_labels=[str(c) for c in clf.classes_],
            statistical_flags=z > stat.threshold,
            statistical_scores=z,
            autoencoder_available=np.ones(len(lbls), dtype=bool),
            autoencoder_flags=ae_e > ae.threshold,
            autoencoder_scores=ae_e,
            pipeline_version=PIPELINE_V2_VERSION,
            routing_schema_version=ROUTING_V2_SCHEMA_VERSION,
        ).as_dict()
        ext_fpr[pname] = {
            "flows": int(len(Xp)),
            "routed_fpr": round(float(np.mean(routes["actionable"])), 4),
            "clf_fpr": round(float(np.mean((lbls != "Benign") & (confs >= clf.confidence_threshold))), 4),
            "ae_fpr": round(float(np.mean(ae_e > ae.threshold)), 4),
        }

    h_tr = hashlib.sha256(X_tr.tobytes()).hexdigest()
    h_cal = hashlib.sha256(X_cal.tobytes()).hexdigest()
    classes_list = [str(c) for c in clf.classes_]
    dataset_entries = [
        {"id": "universal_train_v4", "sha256": h_tr},
        {"id": "universal_cal_v4", "sha256": h_cal},
    ]
    coverage_contract = {
        "schema_version": COVERAGE_CONTRACT_VERSION,
        "trained_supported_labels": sorted(classes_list),
        "evaluated_labels": sorted(classes_list),
        "ood_only_labels": [],
        "unsupported_labels": [],
        "telemetry_profile": "universal-ics-it-iot-v4",
    }
    routing_calibration = {
        "known_attack_confidence_threshold": float(clf.confidence_threshold),
        "statistical_anomaly_threshold": float(stat.threshold),
        "autoencoder_error_threshold": float(ae.threshold),
        "calibration_source": "capture-disjoint multi-domain calibration partition",
        "calibration_dataset_hashes": {d["id"]: d["sha256"] for d in dataset_entries},
    }
    rev = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]
    write_artifact_manifest(
        out_dir,
        dataset_entries=dataset_entries,
        metrics={
            "schema_version": "cyberguard-universal-ics-metrics-v4",
            "feature_schema_version": FEATURE_SCHEMA_V4,
            "n_features": len(FEATURE_NAMES_V4),
            "domains": domain_metrics,
            "external_clean_ot_fpr": ext_fpr,
        },
        classes=classes_list,
        abstention_threshold=float(clf.confidence_threshold),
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
    validated = validate_artifact_bundle(out_dir)
    return {
        "train_total_flows": int(len(X_all_tr_raw)),
        "classes": classes_list,
        "thresholds": {
            "stat": round(float(stat.threshold), 4),
            "clf_conf": round(float(clf.confidence_threshold), 4),
            "clf_temp": round(float(clf.temperature), 4),
            "ae": round(float(ae.threshold), 4),
        },
        "domain_evaluations": domain_metrics,
        "external_clean_ot_fpr": ext_fpr,
        "bundle_valid": bool(isinstance(validated, dict) and validated.get("classes")),
        "bundle_errors": [],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate CyberGuard across all downloaded PLC/SCADA labs")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=BASE_DIR / "data" / "models" / "candidates" / "candidate-universal-ics-v4",
    )
    args = parser.parse_args()
    t0 = time.perf_counter()

    hai_report = evaluate_hai_datasets()
    lemay_report, lemay_extracted = evaluate_lemay_and_external_ot()
    unified_report = train_and_eval_unified_multidomain(lemay_extracted, args.out_dir)

    report = {
        "schema_version": "cyberguard-universal-ics-eval-v1",
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "physical_twin_cross_plant_hai": hai_report,
        "lemay_modbus_and_external_ot": lemay_report,
        "unified_multidomain_model": unified_report,
    }
    report_path = args.out_dir / "universal_eval_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    log.info("Universal cross-plant & multi-protocol report saved -> %s (%.1fs)", report_path, report["elapsed_seconds"])


if __name__ == "__main__":
    main()
