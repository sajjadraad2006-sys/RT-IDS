"""Multi-capture evaluation of CyberGuard OT/ICS Suricata Rule Pack v2 (40 rules).

Measures actionable alerts vs routine info/audit write events across real benign and attack
PCAPs so false-positive tuning stays verified against ground-truth captures.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.safety.ot_policy import OTSignatureMatcher, scan_pcap_with_ot_policy

DEFAULT_SUITE: List[Tuple[str, str, str]] = [
    ("BENIGN", "snap7_s300_readVar", "data/datasets/external/public_plc_pcaps/gymgit_s7/snap7_s300_readVar.pcapng"),
    ("BENIGN", "wincc_s400_production", "data/datasets/external/public_plc_pcaps/gymgit_s7/wincc_s400_production.pcapng"),
    ("BENIGN", "iti_plant1_multiprotocol", "data/datasets/external/public_plc_pcaps/iti_combined/Plant1.pcap"),
    ("BENIGN", "plant_a_steady", "data/datasets/ics_level_control_v2/eval_heldout/eval_benign_steady.pcap"),
    ("BENIGN", "plant_b_train_benign_1", "data/datasets/ics_plant_b_pickplace/extended/train_benign_1.pcap"),
    ("BENIGN", "plant_d_warehouse", "data/datasets/ics_plant_d_warehouse/benign_warehouse_normal.pcap"),
    ("BENIGN", "4sics_day2_sample50k", "data/datasets/external/4sics/4SICS-GeekLounge-151021.pcap"),
    ("BENIGN", "ait_webserver_day1_50k", "data/datasets/independent_pcap_eval/ait_webserver_day1.pcap"),
    ("ATTACK", "step7_s300_stop", "data/datasets/external/public_plc_pcaps/gymgit_s7/step7_s300_stop.pcapng"),
    ("ATTACK", "snap7_s300_stop", "data/datasets/external/public_plc_pcaps/gymgit_s7/snap7_s300_stop.pcapng"),
    ("ATTACK", "tia_s300_downloadOb1", "data/datasets/external/public_plc_pcaps/gymgit_s7/tia_s300_downloadOb1.pcapng"),
    ("ATTACK", "tia_s300_downloadHwConfig", "data/datasets/external/public_plc_pcaps/gymgit_s7/tia_s300_downloadHwConfig.pcapng"),
    ("ATTACK", "step7_s300_AuthPassword", "data/datasets/external/public_plc_pcaps/gymgit_s7/step7_s300_AuthPassword.pcapng"),
    ("ATTACK", "eip_firmware_change", "data/datasets/external/public_plc_pcaps/iti_eip/EIP-FirmwareChange.pcap"),
    ("ATTACK", "eip_control_proto", "data/datasets/external/public_plc_pcaps/iti_eip/EIP-ControlProtocolChangeAttempt.pcap"),
    ("ATTACK", "plant_a_portscan", "data/datasets/ics_level_control_v2/eval_heldout/eval_portscan.pcap"),
    ("ATTACK", "plant_b_portscan", "data/datasets/ics_plant_b_pickplace/extended/test_attack_portscan_1.pcap"),
    ("ATTACK", "plant_a_flood", "data/datasets/ics_level_control_v2/eval_heldout/eval_query_flood.pcap"),
    ("ATTACK", "plant_b_flood_50k", "data/datasets/ics_plant_b_pickplace/extended/test_attack_flood_1.pcap"),
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate CyberGuard OT Suricata v2 rules on real PCAPs")
    parser.add_argument("--max-packets", type=int, default=50_000)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    matcher = OTSignatureMatcher()
    rows = []
    benign_actionable_total = 0
    attack_detected = 0
    attack_total = 0

    print(f"CyberGuard OT/ICS Rule Pack v2 — {len(matcher.rules)} rules (max_packets={args.max_packets})")
    print(f"{'KIND':6s} | {'CAPTURE':28s} | {'PKTS':>6s} | {'ACTION':>6s} | {'AUDIT':>6s} | SIDS")
    print("-" * 100)
    for kind, label, rel_path in DEFAULT_SUITE:
        p = REPO_ROOT / rel_path
        if not p.exists():
            matches = list((REPO_ROOT / "data" / "datasets").rglob(Path(rel_path).name))
            p = matches[0] if matches else p
        if not p.exists():
            print(f"{kind:6s} | {label:28s} |   MISS |      - |      - | {rel_path}")
            continue
        r = scan_pcap_with_ot_policy(p, matcher=matcher, max_packets=args.max_packets)
        act = r["actionable_signature_matches"]
        aud = r["audit_write_events"]
        if kind == "BENIGN":
            benign_actionable_total += act
        else:
            attack_total += 1
            if act > 0:
                attack_detected += 1
        print(f"{kind:6s} | {label:28s} | {r['packets_scanned']:6d} | {act:6d} | {aud:6d} | {r['counts_by_sid']}")
        rows.append({
            "kind": kind,
            "label": label,
            "pcap": rel_path,
            "packets_scanned": r["packets_scanned"],
            "actionable_signature_matches": act,
            "audit_write_events": aud,
            "counts_by_severity": r["counts_by_severity"],
            "counts_by_sid": r["counts_by_sid"],
        })

    print("-" * 100)
    print(f"BENIGN actionable false positives total : {benign_actionable_total}")
    print(f"ATTACK captures caught (actionable > 0) : {attack_detected}/{attack_total}")

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(
                {
                    "rules_loaded": len(matcher.rules),
                    "benign_actionable_total": benign_actionable_total,
                    "attack_detected": attack_detected,
                    "attack_total": attack_total,
                    "results": rows,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"Saved JSON report to {args.json_out}")


if __name__ == "__main__":
    main()
