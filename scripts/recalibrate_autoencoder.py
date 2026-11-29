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

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import time
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.features import FEATURE_SCHEMA_V4, extract_features_dataframe
from backend.detection.integrity import validate_artifact_bundle
from backend.detection.normalizer import Normalizer
from backend.detection.pcap_extractor import extract_pcap_flows
from backend.detection.shadow import _load_bundle
from backend.detection.trainer import normalize_label


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def recalibrate_site_local_bundle(
    bundle_dir: Path,
    pcap_paths: list[Path],
    *,
    output_bundle: Path | None = None,
    quantile: float = 99.0,
    n_clusters: int = 24,
    train_fraction: float = 0.5,
    max_flows: int | None = None,
    filter_lan_noise: bool = False,
) -> dict:
    """Recalibrate Stage 4 Autoencoder centroids and threshold on site-local PCAP benign traffic."""
    src_dir = bundle_dir.resolve()
    dst_dir = (output_bundle or src_dir).resolve()
    metadata, norm, _stat, _clf, ae = _load_bundle(src_dir)
    pcap_schema = "v4" if metadata.get("feature_schema_version") == FEATURE_SCHEMA_V4 else "v1"

    if dst_dir != src_dir:
        dst_dir.mkdir(parents=True, exist_ok=True)
        for item in src_dir.iterdir():
            if item.is_file():
                shutil.copy2(item, dst_dir / item.name)

    X_parts = []
    for p in pcap_paths:
        X_raw, _ts, _dicts, stats = extract_pcap_flows(
            p,
            max_flows=max_flows,
            filter_lan_noise=filter_lan_noise,
            schema_version=pcap_schema,
        )
        if len(X_raw) == 0:
            continue
        if 0.0 < train_fraction < 1.0:
            take = max(10, int(len(X_raw) * train_fraction))
            X_parts.append(X_raw[:take])
        else:
            X_parts.append(X_raw)
        print(f"Loaded {len(X_parts[-1])}/{len(X_raw)} flows from {p.name} ({stats.packets_ipv4_parsed} IPv4 pkts)")

    if not X_parts:
        raise ValueError("No flows extracted from site-local PCAP inputs")

    X_local = np.concatenate(X_parts, axis=0)
    X_local_norm = norm.transform(X_local)
    ae.recalibrate_site_local(X_local_norm, quantile=quantile, n_clusters=n_clusters)

    ae_path = dst_dir / "autoencoder.pt"
    ae.save(ae_path)

    artifacts_path = dst_dir / "artifacts.json"
    if artifacts_path.is_file():
        artifacts_meta = json.loads(artifacts_path.read_text(encoding="utf-8"))
        artifacts_meta["artifacts"]["autoencoder.pt"] = {
            "bytes": ae_path.stat().st_size,
            "sha256": sha256_file(ae_path),
        }
        artifacts_meta.setdefault("autoencoder", {})
        artifacts_meta["autoencoder"].update({
            "k": ae.k,
            "quantile": ae.quantile,
            "n_latent_clusters": ae.n_latent_clusters,
            "threshold": float(ae.threshold),
            "threshold_status": "site_local_calibrated_p99",
            "site_local_calibration": {
                "pcaps": [p.name for p in pcap_paths],
                "samples": int(len(X_local)),
                "train_fraction": float(train_fraction),
            },
        })
        if "routing_calibration" in artifacts_meta and isinstance(artifacts_meta["routing_calibration"], dict):
            artifacts_meta["routing_calibration"]["autoencoder_error_threshold"] = float(ae.threshold)
            artifacts_meta["routing_calibration"]["site_local_recalibrated"] = True
        artifacts_path.write_text(json.dumps(artifacts_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    validate_artifact_bundle(dst_dir)
    summary = {
        "source_bundle": str(src_dir),
        "output_bundle": str(dst_dir),
        "samples": int(len(X_local)),
        "n_latent_clusters": int(ae.n_latent_clusters),
        "threshold": float(ae.threshold),
        "mean_error": float(ae._mean_err),
    }
    print("Site-local recalibration summary:", json.dumps(summary, indent=2))
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Recalibrate CyberGuard Stage 4 Autoencoder.")
    parser.add_argument("--bundle", type=Path, default=None, help="Source bundle directory for site-local PCAP calibration.")
    parser.add_argument("--pcap", type=Path, action="append", default=[], help="Local benign PCAP/PCAPNG file (repeatable).")
    parser.add_argument("--output-bundle", type=Path, default=None, help="Output bundle directory (defaults to in-place on --bundle).")
    parser.add_argument("--quantile", type=float, default=99.0, help="Empirical percentile threshold (default: 99.0).")
    parser.add_argument("--clusters", type=int, default=24, help="Multi-centroid Mahalanobis cluster count (default: 24).")
    parser.add_argument("--train-fraction", type=float, default=0.5, help="Fraction of flows from each PCAP used for calibration (default: 0.5).")
    parser.add_argument("--max-flows", type=int, default=None, help="Optional cap on flows read per PCAP.")
    parser.add_argument("--filter-lan-noise", action="store_true", help="Filter mDNS/SSDP/LLMNR/NetBIOS noise.")
    args = parser.parse_args()

    if args.bundle is not None or args.pcap:
        if args.bundle is None or not args.pcap:
            raise SystemExit("Both --bundle and at least one --pcap are required for site-local calibration mode.")
        recalibrate_site_local_bundle(
            args.bundle,
            args.pcap,
            output_bundle=args.output_bundle,
            quantile=args.quantile,
            n_clusters=args.clusters,
            train_fraction=args.train_fraction,
            max_flows=args.max_flows,
            filter_lan_noise=args.filter_lan_noise,
        )
        return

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
