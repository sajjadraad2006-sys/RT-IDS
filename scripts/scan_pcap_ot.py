"""CLI: Scan any PCAP/PCAPNG with zero-training-data Suricata OT rules & optional Allowlist.

Examples:
    python scripts/scan_pcap_ot.py path/to/capture.pcap
    python scripts/scan_pcap_ot.py attack.pcap --learn-from benign.pcap
    python scripts/scan_pcap_ot.py attack.pcap --allowlist data/rules/ot_allowlist.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.safety.ot_policy import (
    OTAllowlistPolicy,
    OTSignatureMatcher,
    scan_pcap_with_ot_policy,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-Data OT/ICS Suricata Signature & Allowlist PCAP Scanner")
    parser.add_argument("pcap", type=Path, help="Target .pcap/.pcapng to scan")
    parser.add_argument("--allowlist", type=Path, default=None, help="Existing ot_allowlist.json policy")
    parser.add_argument("--learn-from", type=Path, default=None, help="Learn allowlist from a benign PCAP first")
    parser.add_argument("--save-policy", type=Path, default=None, help="Save learned allowlist JSON")
    parser.add_argument("--max-packets", type=int, default=200000)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    policy = None
    if args.learn_from is not None:
        policy = OTAllowlistPolicy.learn_from_pcap(args.learn_from, max_packets=args.max_packets)
        print(f"[Allowlist] Learned {len(policy.assets)} OT asset(s) from {args.learn_from.name}")
        if args.save_policy is not None:
            policy.save(args.save_policy)
            print(f"[Allowlist] Saved policy to {args.save_policy}")
    elif args.allowlist is not None:
        policy = OTAllowlistPolicy.load(args.allowlist)

    report = scan_pcap_with_ot_policy(
        args.pcap,
        allowlist=policy,
        matcher=OTSignatureMatcher(),
        max_packets=args.max_packets,
    )
    print(
        f"[Scan] {args.pcap.name}: packets={report['packets_scanned']} rules={report['rules_loaded']} "
        f"actionable={report['actionable_signature_matches']} audit_writes={report['audit_write_events']} "
        f"allowlist_violations={report['total_allowlist_violations']}"
    )
    if report["counts_by_sid"]:
        print("  SID counts:", report["counts_by_sid"])
    if report.get("counts_by_severity"):
        print("  Severity counts:", report["counts_by_severity"])
    actionable = [ev for ev in report["signature_alerts"] if not ev.get("cyberguard_ot", {}).get("audit_only")]
    audits = [ev for ev in report["signature_alerts"] if ev.get("cyberguard_ot", {}).get("audit_only")]
    for ev in (actionable + report["allowlist_alerts"] + audits)[:12]:
        a = ev["alert"]
        sev = ev.get("cyberguard_ot", {}).get("severity", "?")
        print(f"  - [{sev.upper()}] [SID {a['signature_id']}] {a['signature']} ({ev['src_ip']} -> {ev['dest_ip']}:{ev['dest_port']})")
    if args.json_out is not None:
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[Scan] Wrote JSON report to {args.json_out}")


if __name__ == "__main__":
    main()
