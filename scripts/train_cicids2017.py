"""Train CyberGuard on the real 2.83M row CICIDS2017 dataset using GPU acceleration."""
import logging
import sys
import time
from pathlib import Path

# Configure logging to stdout
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)

# Add repo root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.detection.trainer import train_all

if __name__ == "__main__":
    t0 = time.time()
    csv_dir = Path("cyberguard/datasets/cicids2017_real")
    manifest_path = Path("cyberguard/datasets/cicids2017_real_manifest.json")
    out_dir = Path("data/models/candidate_cicids2017")
    out_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"=== Starting Training on Full CICIDS2017 Dataset ===")
    print(f"Source Directory: {csv_dir}")
    print(f"Manifest Path:    {manifest_path}")
    print(f"Output Directory:  {out_dir}")
    
    results = train_all(
        csv_dir=csv_dir,
        out_dir=out_dir,
        manifest_path=manifest_path,
        allow_fixture=False,
    )
    
    elapsed = time.time() - t0
    clf_metrics = results.get("classifier", {})
    ae_metrics = results.get("autoencoder", {})
    print(f"\n=== Training Complete in {elapsed:.1f}s ===")
    print(f"F1 (weighted): {clf_metrics.get('f1', 'N/A')}")
    print(f"Macro F1:      {clf_metrics.get('macro_f1', 'N/A')}")
    print(f"Precision:     {clf_metrics.get('precision', 'N/A')}")
    print(f"Recall:        {clf_metrics.get('recall', 'N/A')}")
    print(f"Classes:       {clf_metrics.get('confusion_matrix_labels', [])}")
    print(f"AE threshold:  {ae_metrics.get('threshold', 'N/A')} (ratio={ae_metrics.get('attack_to_benign_ratio', 'N/A')}x)")
