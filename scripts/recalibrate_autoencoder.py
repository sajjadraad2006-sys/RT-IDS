"""Recalibrate CyberGuard Deep Autoencoder on Real CICIDS2017 Benign Traffic.

IMPORTANT: Normalizer is shared across Stage 2 (StatisticalFilter), Stage 3
(AttackClassifier), and Stage 4 (AutoencoderDetector). Rewriting normalizer.pkl
without retraining Stage 2 and Stage 3 introduces train-serve feature skew.
Therefore, this script reuses the bundle's existing normalizer.pkl when
log_transform_skewed=True is already active, and refuses to replace
normalizer.pkl alone if it differs — directing full retraining via
scripts/train_cicids2017.py.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import time
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.features import extract_features_dataframe
from backend.detection.normalizer import Normalizer
from backend.detection.trainer import normalize_label


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    print("=== Starting Autoencoder Recalibration ===")
    t0 = time.time()

    out_dir = BASE_DIR / "data/models/candidate_cicids2017"
    norm_path = out_dir / "normalizer.pkl"
    ae_path = out_dir / "autoencoder.pt"
    metrics_path = out_dir / "metrics.json"
    artifacts_path = out_dir / "artifacts.json"

    if not norm_path.is_file():
        raise FileNotFoundError(
            f"Missing {norm_path}. Run scripts/train_cicids2017.py to build the full bundle."
        )

    norm = Normalizer().load(norm_path)
    if not norm.log_transform_skewed:
        raise RuntimeError(
            "Existing normalizer.pkl was trained with log_transform_skewed=False. "
            "Changing normalizer.pkl without retraining classifier.pkl and statistical.pkl "
            "breaks Stage 2/3 predictions. Run `python scripts/train_cicids2017.py` instead."
        )

    csv_paths = [
        ("cyberguard/datasets/cicids2017_real/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", 15000, 20000),
        ("cyberguard/datasets/cicids2017_real/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv", 15000, 20000),
        ("cyberguard/datasets/cicids2017_real/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv", 10000, 2500),
        ("cyberguard/datasets/cicids2017_real/Tuesday-WorkingHours.pcap_ISCX.csv", 15000, 8000),
        ("cyberguard/datasets/cicids2017_real/Wednesday-workingHours.pcap_ISCX.csv", 25000, 20000),
    ]

    benign_dfs, attack_dfs = [], []
    for path_str, n_b, n_a in csv_paths:
        p = BASE_DIR / path_str
        if not p.is_file():
            continue
        print(f"Reading {p.name}...")
        df = pd.read_csv(p, low_memory=False)
        df.columns = df.columns.str.strip()
        lbl_col = next(c for c in df.columns if c.lower() == "label")
        labels = df[lbl_col].astype(str).map(normalize_label)
        benign_dfs.append(df[labels == "Benign"].head(n_b))
        attack_dfs.append(df[labels != "Benign"].head(n_a))

    if not benign_dfs or not attack_dfs:
        raise FileNotFoundError(
            "CICIDS2017 CSVs not found under cyberguard/datasets/cicids2017_real/."
        )

    all_benign_df = pd.concat(benign_dfs, ignore_index=True)
    all_attack_df = pd.concat(attack_dfs, ignore_index=True)

    print(f"Extracting features from {len(all_benign_df)} benign and {len(all_attack_df)} attack flows...")
    X_benign = np.nan_to_num(extract_features_dataframe(all_benign_df), nan=0.0, posinf=0.0, neginf=0.0)
    X_attack = np.nan_to_num(extract_features_dataframe(all_attack_df), nan=0.0, posinf=0.0, neginf=0.0)

    # Shuffle deterministically across captures before splitting train/val/test
    rng = np.random.default_rng(42)
    perm = rng.permutation(len(X_benign))
    X_benign = X_benign[perm]

    X_tr_b = norm.transform(X_benign[:50000])
    X_val_b = norm.transform(X_benign[50000:65000])
    X_te_b = norm.transform(X_benign[65000:])
    X_te_a = norm.transform(X_attack)

    print("Training PyTorch Autoencoder (25 epochs, p99.0 validation calibration)...")
    ae = AutoencoderDetector(n_features=X_tr_b.shape[1], quantile=99.0).fit(
        X_tr_b, X_val_b, epochs=25, batch=512
    )

    err_b = ae.errors(X_te_b)
    err_a = ae.errors(X_te_a)

    mean_b = float(err_b.mean())
    mean_a = float(err_a.mean())
    thresh = float(ae.threshold)
    flagged_attacks = int((err_a > thresh).sum())
    flagged_benign = int((err_b > thresh).sum())

    print("\n" + "=" * 60)
    print("RECALIBRATION RESULTS:")
    print(f"  * Mean Reconstruction Error (Benign): {mean_b:.4f}")
    print(f"  * Mean Reconstruction Error (Attack): {mean_a:.4f}")
    print(f"  * Attack / Benign Error Ratio:        {mean_a / max(mean_b, 1e-6):.2f}x")
    print(f"  * Calibrated Anomaly Threshold:       {thresh:.4f}")
    print(f"  * Anomaly Detection on Attacks:       {flagged_attacks}/{len(err_a)} ({(flagged_attacks/len(err_a))*100:.1f}%)")
    print(f"  * False Alarm on Benign:              {flagged_benign}/{len(err_b)} ({(flagged_benign/len(err_b))*100:.2f}%)")
    print("=" * 60)

    print(f"\nSaving recalibrated autoencoder weights to {ae_path}...")
    ae.save(ae_path)

    ae_summary = {
        "threshold": round(thresh, 4),
        "quantile": ae.quantile,
        "flagged_unknown_anomaly": flagged_attacks + flagged_benign,
        "flagged_attack": flagged_attacks,
        "flagged_benign": flagged_benign,
        "benign_fpr": round(flagged_benign / max(len(err_b), 1), 6),
        "attack_detection_rate": round(flagged_attacks / max(len(err_a), 1), 6),
        "mean_error_benign": round(mean_b, 4),
        "mean_error_attack": round(mean_a, 4),
        "attack_to_benign_ratio": round(mean_a / max(mean_b, 1e-6), 2),
        "calibration_status": "recalibrated_log1p_volumetric_p99",
    }

    if metrics_path.is_file():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        metrics["autoencoder"] = ae_summary
        metrics_path.write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Updated metrics.json.")
    else:
        metrics = None

    if artifacts_path.is_file():
        artifacts_meta = json.loads(artifacts_path.read_text(encoding="utf-8"))
        artifacts_meta["artifacts"]["autoencoder.pt"] = {
            "bytes": ae_path.stat().st_size,
            "sha256": sha256_file(ae_path),
        }
        artifacts_meta["autoencoder"] = {
            "k": ae.k,
            "quantile": ae.quantile,
            "threshold": round(thresh, 4),
            "threshold_status": "calibrated_validation_p99",
        }
        if metrics is not None:
            artifacts_meta["metrics"] = metrics
        artifacts_path.write_text(json.dumps(artifacts_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Updated artifacts.json cryptographic manifest and embedded metrics.")

    print(f"\nAutoencoder recalibration complete in {time.time() - t0:.1f}s.")


if __name__ == "__main__":
    main()
