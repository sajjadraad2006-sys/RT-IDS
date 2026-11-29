"""Evaluate an integrity-verified CyberGuard bundle on independent PCAP files.

Converts raw ``.pcap`` / ``.pcapng`` / ``.pcap.gz`` captures into the exact 32
canonical flow features (``backend.detection.pcap_extractor``), runs Pipeline v2
via ``backend.detection.shadow._load_bundle`` and ``DetectionPipeline``, and
reports routing distributions, anomaly rates, and (if labels are provided)
precision/recall/F1 without touching active bundle pointers.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
from sklearn.metrics import precision_recall_fscore_support

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.detection.benchmark_labels import (  # noqa: E402
    Ctu13BinetflowIndex,
    label_ait_russellmitchell_batch,
)
from backend.detection.bundles import resolve_active_bundle_dir  # noqa: E402
from backend.detection.features import FEATURE_SCHEMA_V4  # noqa: E402
from backend.detection.pcap_extractor import (  # noqa: E402
    export_pcap_to_npz,
    extract_pcap_flows,
)
from backend.detection.pipeline import DetectionPipeline  # noqa: E402
from backend.detection.shadow import _load_bundle  # noqa: E402


DEFAULT_CANDIDATE = BASE_DIR / "data" / "models" / "candidates" / "candidate-unified-2017-2022-v2"


def _default_bundle_dir() -> Path:
    if DEFAULT_CANDIDATE.is_dir():
        return DEFAULT_CANDIDATE
    return resolve_active_bundle_dir()


def _collect_inputs(
    pcaps: list[str],
    label: str | None,
    spec_path: Path | None,
    label_adapter: str | None = None,
    binetflow: Path | None = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if spec_path is not None:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        for entry in spec.get("captures", []):
            items.append({
                "path": Path(entry["path"]),
                "label": entry.get("label"),
                "label_adapter": entry.get("label_adapter"),
                "binetflow": Path(entry["binetflow"]) if entry.get("binetflow") else None,
            })
    for raw in pcaps:
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.suffix.lower() in {".pcap", ".pcapng"} or child.name.lower().endswith((".pcap.gz", ".pcapng.gz")):
                    items.append({
                        "path": child,
                        "label": label,
                        "label_adapter": label_adapter,
                        "binetflow": binetflow,
                    })
        else:
            items.append({
                "path": p,
                "label": label,
                "label_adapter": label_adapter,
                "binetflow": binetflow,
            })
    if not items:
        raise ValueError("No PCAP inputs provided via --pcap or --spec")
    return items


def evaluate_pcaps(
    bundle_dir: Path,
    inputs: list[tuple[Path, str | None] | dict[str, Any]],
    *,
    max_flows_per_file: int | None = None,
    filter_lan_noise: bool = False,
    export_npz_dir: Path | None = None,
    export_fingerprints_dir: Path | None = None,
) -> dict[str, Any]:
    metadata, norm, stat, clf, ae = _load_bundle(bundle_dir)
    pipeline = DetectionPipeline(norm, stat, clf, ae, artifact_metadata=metadata)
    pcap_schema = "v4" if metadata.get("feature_schema_version") == FEATURE_SCHEMA_V4 else "v1"

    per_file_reports: list[dict[str, Any]] = []
    all_true_labels: list[str] = []
    all_pred_labels: list[str] = []
    all_actionable: list[bool] = []
    all_ae_flags: list[bool] = []
    route_totals: Counter[str] = Counter()
    pred_totals: Counter[str] = Counter()
    ae_flagged = 0
    stat_flagged = 0
    total_flows = 0
    total_infer_sec = 0.0
    ctu_cache: dict[Path, Ctu13BinetflowIndex] = {}

    for item in inputs:
        if isinstance(item, dict):
            pcap_path = Path(item["path"])
            gt_label = item.get("label")
            label_adapter = item.get("label_adapter")
            binetflow_path = Path(item["binetflow"]) if item.get("binetflow") else None
        else:
            pcap_path, gt_label = item
            label_adapter = None
            binetflow_path = None

        if export_npz_dir is not None and gt_label is not None:
            npz_out = export_npz_dir / f"{pcap_path.stem}.npz"
            fp_out = (export_fingerprints_dir / f"{pcap_path.stem}.fingerprints.jsonl") if export_fingerprints_dir else None
            export_pcap_to_npz(
                pcap_path,
                npz_out,
                label=gt_label,
                sidecar_jsonl=fp_out,
                max_flows=max_flows_per_file,
                filter_lan_noise=filter_lan_noise,
                schema_version=pcap_schema,
            )

        X, ts_ns, flow_dicts, stats = extract_pcap_flows(
            pcap_path,
            max_flows=max_flows_per_file,
            filter_lan_noise=filter_lan_noise,
            schema_version=pcap_schema,
        )
        started = time.perf_counter()
        alerts = pipeline.detect_batch(flow_dicts) if flow_dicts else []
        infer_sec = time.perf_counter() - started
        total_infer_sec += infer_sec

        file_routes = Counter(a.route for a in alerts)
        file_preds = Counter(a.evidence["classifier"]["label"] for a in alerts)
        file_ae = sum(1 for a in alerts if a.evidence["autoencoder"]["flagged"])
        file_stat = sum(1 for a in alerts if a.evidence["statistical"]["flagged"])

        route_totals.update(file_routes)
        pred_totals.update(file_preds)
        ae_flagged += file_ae
        stat_flagged += file_stat
        total_flows += len(alerts)

        file_gt_labels: list[str] | None = None
        if alerts:
            if label_adapter == "ait_russellmitchell":
                file_gt_labels = label_ait_russellmitchell_batch(flow_dicts, ts_ns)
            elif binetflow_path is not None:
                if binetflow_path not in ctu_cache:
                    ctu_cache[binetflow_path] = Ctu13BinetflowIndex(binetflow_path)
                file_gt_labels = ctu_cache[binetflow_path].label_batch(flow_dicts)
            elif gt_label is not None:
                file_gt_labels = [str(gt_label)] * len(alerts)

        file_gt_counts: dict[str, int] | None = None
        if file_gt_labels is not None:
            file_gt_counts = dict(sorted(Counter(file_gt_labels).items()))
            for gt_lbl, a in zip(file_gt_labels, alerts):
                all_true_labels.append(gt_lbl)
                all_pred_labels.append(str(a.evidence["classifier"]["label"]))
                all_actionable.append(a.route != "benign")
                all_ae_flags.append(bool(a.evidence["autoencoder"]["flagged"]))

        per_file_reports.append({
            "pcap": str(pcap_path),
            "ground_truth_label": gt_label if label_adapter is None and binetflow_path is None else (label_adapter or "ctu13_binetflow"),
            "ground_truth_counts": file_gt_counts,
            "packets_total": stats.packets_total,
            "packets_ipv4_parsed": stats.packets_ipv4_parsed,
            "flows_evaluated": len(alerts),
            "inference_seconds": round(infer_sec, 4),
            "routes": dict(file_routes),
            "classifier_predictions": dict(file_preds),
            "autoencoder_flagged": file_ae,
            "statistical_flagged": file_stat,
        })

    report: dict[str, Any] = {
        "schema_version": "cyberguard-pcap-evaluation-v1",
        "bundle_dir": str(bundle_dir),
        "pipeline_version": pipeline.artifact_pipeline_version,
        "production_approved": bool(metadata.get("production_approved", False)),
        "total_flows": total_flows,
        "throughput_flows_per_sec": round(total_flows / max(total_infer_sec, 1e-9), 1),
        "routes": dict(route_totals),
        "classifier_predictions": dict(pred_totals),
        "autoencoder_flag_rate": round(ae_flagged / max(total_flows, 1), 6),
        "statistical_flag_rate": round(stat_flagged / max(total_flows, 1), 6),
        "files": per_file_reports,
    }

    if all_true_labels:
        y_true = np.asarray(all_true_labels)
        y_pred = np.asarray(all_pred_labels)
        act = np.asarray(all_actionable, dtype=bool)
        ae_arr = np.asarray(all_ae_flags, dtype=bool)
        wp, wr, wf1, _ = precision_recall_fscore_support(y_true, y_pred, average="weighted", zero_division=0)
        mp, mr, mf1, _ = precision_recall_fscore_support(y_true, y_pred, average="macro", zero_division=0)
        labels_present = sorted(set(y_true.tolist()) | set(y_pred.tolist()))
        cp, cr, cf1, csup = precision_recall_fscore_support(
            y_true, y_pred, labels=labels_present, average=None, zero_division=0
        )
        per_class = {
            lbl: {
                "precision": round(float(cp[i]), 4),
                "recall": round(float(cr[i]), 4),
                "f1": round(float(cf1[i]), 4),
                "support": int(csup[i]),
            }
            for i, lbl in enumerate(labels_present)
            if int(csup[i]) > 0
        }
        y_true_att = y_true != "Benign"
        bin_metrics: dict[str, Any] = {}
        if y_true_att.any() and (~y_true_att).any():
            bp, br, bf1, _ = precision_recall_fscore_support(y_true_att, act, average="binary", zero_division=0)
            ben_fpr = float(np.sum(act & ~y_true_att) / max(np.sum(~y_true_att), 1))
            ae_ben_fpr = float(np.sum(ae_arr & ~y_true_att) / max(np.sum(~y_true_att), 1))
            ae_att_rate = float(np.sum(ae_arr & y_true_att) / max(np.sum(y_true_att), 1))
            bin_metrics = {
                "precision": round(float(bp), 4),
                "recall": round(float(br), 4),
                "f1": round(float(bf1), 4),
                "benign_fpr": round(ben_fpr, 6),
                "autoencoder_benign_fpr": round(ae_ben_fpr, 6),
                "autoencoder_attack_detection_rate": round(ae_att_rate, 6),
            }
        elif y_true_att.any():
            bin_metrics = {"attack_detection_rate_actionable": round(float(act.mean()), 6)}
        else:
            bin_metrics = {"benign_fpr_actionable": round(float(act.mean()), 6)}

        report["labeled_metrics"] = {
            "accuracy": round(float(np.mean(y_true == y_pred)), 4),
            "weighted_f1": round(float(wf1), 4),
            "weighted_precision": round(float(wp), 4),
            "weighted_recall": round(float(wr), 4),
            "macro_f1": round(float(mf1), 4),
            "macro_precision": round(float(mp), 4),
            "macro_recall": round(float(mr), 4),
            "per_class": per_class,
            "pipeline_binary": bin_metrics,
        }

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate a CyberGuard bundle on independent PCAP files.")
    parser.add_argument("--bundle", type=Path, default=_default_bundle_dir(), help="Path to model bundle directory.")
    parser.add_argument("--pcap", action="append", default=[], help="PCAP/PCAPNG file or directory (repeatable).")
    parser.add_argument("--label", default=None, help="Optional single ground-truth label for --pcap inputs.")
    parser.add_argument("--label-adapter", default=None, choices=("ait_russellmitchell",), help="Per-flow ground-truth label adapter.")
    parser.add_argument("--binetflow", type=Path, default=None, help="Optional CTU-13 .binetflow file for per-flow ground-truth labels.")
    parser.add_argument("--spec", type=Path, default=None, help="Optional JSON spec listing captures & labels.")
    parser.add_argument("--max-flows", type=int, default=None, help="Optional max flows extracted per PCAP.")
    parser.add_argument("--filter-lan-noise", action="store_true", help="Filter mDNS/SSDP/LLMNR/NetBIOS noise.")
    parser.add_argument("--export-npz-dir", type=Path, default=None, help="Optional directory to save canonical .npz files.")
    parser.add_argument("--export-fingerprints-dir", type=Path, default=None, help="Optional directory for JSONL fingerprint sidecars.")
    parser.add_argument("--output-json", type=Path, default=None, help="Optional path to write JSON evaluation report.")
    args = parser.parse_args()

    inputs = _collect_inputs(args.pcap, args.label, args.spec, args.label_adapter, args.binetflow)
    report = evaluate_pcaps(
        args.bundle.resolve(),
        inputs,
        max_flows_per_file=args.max_flows,
        filter_lan_noise=args.filter_lan_noise,
        export_npz_dir=args.export_npz_dir,
        export_fingerprints_dir=args.export_fingerprints_dir,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
