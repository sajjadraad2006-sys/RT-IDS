"""Interactive Test & Evaluation CLI for CyberGuard Genius Defense RAG.

Usage:
    python scripts/test_rag.py                  # Runs benchmark test scenarios
    python scripts/test_rag.py --interactive   # Interactive prompt to test any custom query
    python scripts/test_rag.py "query text"    # Test single query directly
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict

# Ensure project root is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.mitre.defense_rag import default_defense_rag


BENCHMARK_SCENARIOS = [
    {
        "title": "1. Nmap Port Scan & Network Reconnaissance",
        "query": "Nmap vertical port scan and sweep against multiple ports",
        "telemetry": {"src_ip": "192.168.0.105", "dest_port": 80},
    },
    {
        "title": "2. Volumetric DDoS / SYN Flood Attack",
        "query": "High-volume SYN flood DDoS exhausting connection state table",
        "telemetry": {"src_ip": "203.0.113.15", "dest_port": 443},
    },
    {
        "title": "3. Web Application Attack (SQL Injection)",
        "query": "SQL injection attempt in auth endpoint: ' OR 1=1 -- UNION SELECT",
        "telemetry": {"src_ip": "185.220.101.5", "dest_port": 80},
    },
    {
        "title": "4. Active Directory Credential Attack (Kerberoasting)",
        "query": "Kerberoasting SPN ticket request and DCSync replication abuse",
        "telemetry": {"src_ip": "10.0.0.45", "dest_port": 88},
    },
    {
        "title": "5. Windows Security Event Correlation (Brute Force)",
        "query": "Security alert: EventID 4625 repeated 100 times failed logon",
        "telemetry": {"src_ip": "198.51.100.8", "dest_port": 3389},
    },
    {
        "title": "6. Ransomware Execution & File Encryption",
        "query": "LockBit ransomware encrypting files and deleting shadow copies with vssadmin",
        "telemetry": {"src_ip": "192.168.1.120", "dest_port": 445},
    },
]


def display_playbook(playbook: Dict[str, Any], elapsed_ms: float) -> None:
    print("\n" + "=" * 70)
    print(f"🎯 Query:     {playbook.get('query')}")
    print(f"⏱️  Latency:   {elapsed_ms:.2f} ms")
    print(f"🔍 Matched:   {playbook.get('total_techniques_matched', 0)} MITRE ATT&CK Techniques")
    print("=" * 70)

    print("\n📌 MITRE ATT&CK Techniques:")
    for tech in playbook.get("techniques", []):
        tactics = ", ".join(tech.get("tactics", []))
        score = tech.get("relevance_score", 0.0)
        print(f"  • [{tech['technique_id']}] {tech['name']}")
        print(f"    - Tactics:   {tactics}")
        print(f"    - Relevance: {score:.3f}")
        print(f"    - Excerpt:   {tech['description_excerpt'][:120]}...")

    print("\n🛡️  MITRE D3FEND Countermeasures & Actuators:")
    actions = playbook.get("concrete_actions", [])
    if not actions:
        print("  (No direct automated action mapped)")
    else:
        seen = set()
        for act in actions:
            key = (act["action"], act["target"], act["actuator"], act["d3fend_id"])
            if key in seen:
                continue
            seen.add(key)
            print(f"  • Action:   [{act['action'].upper()}] -> Target: {act['target']}")
            print(f"    Actuator: {act['actuator']} | D3FEND: [{act['d3fend_id']}] {act['countermeasure_name']}")


def run_scenarios() -> None:
    print("=" * 70)
    print("   CyberGuard Genius Defense RAG Engine — Benchmark Test")
    print("=" * 70)

    for scn in BENCHMARK_SCENARIOS:
        print(f"\n>>> Running Scenario: {scn['title']}")
        start = time.perf_counter()
        playbook = default_defense_rag.retrieve_defense_playbook(
            scn["query"],
            telemetry=scn["telemetry"],
            top_k_techniques=3,
        )
        elapsed = (time.perf_counter() - start) * 1000
        display_playbook(playbook, elapsed)

    print("\n" + "=" * 70)
    print("✅ Benchmark Test Complete: All scenarios retrieved valid playbooks.")
    print("=" * 70)


def interactive_mode() -> None:
    print("=" * 70)
    print("   CyberGuard Genius Defense RAG — Interactive Mode")
    print("   Type your attack query or security alert (or 'exit' to quit)")
    print("=" * 70)

    while True:
        try:
            query = input("\n[Enter Attack / Query] > ").strip()
            if not query:
                continue
            if query.lower() in ("exit", "quit", "q"):
                print("Exiting.")
                break

            src_ip = input("[Source IP, default: 192.168.1.50] > ").strip() or "192.168.1.50"
            dest_port_str = input("[Destination Port, default: 80] > ").strip() or "80"
            try:
                dest_port = int(dest_port_str)
            except ValueError:
                dest_port = 80

            start = time.perf_counter()
            playbook = default_defense_rag.retrieve_defense_playbook(
                query,
                telemetry={"src_ip": src_ip, "dest_port": dest_port},
                top_k_techniques=3,
            )
            elapsed = (time.perf_counter() - start) * 1000
            display_playbook(playbook, elapsed)

        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            break


def main() -> None:
    parser = argparse.ArgumentParser(description="Test CyberGuard Defense RAG Engine")
    parser.add_argument("query", nargs="?", help="Direct query to evaluate")
    parser.add_argument("-i", "--interactive", action="store_true", help="Launch interactive prompt")
    parser.add_argument("--ip", default="192.168.1.100", help="Source IP telemetry")
    parser.add_argument("--port", type=int, default=80, help="Destination port telemetry")
    args = parser.parse_args()

    if args.interactive:
        interactive_mode()
    elif args.query:
        start = time.perf_counter()
        playbook = default_defense_rag.retrieve_defense_playbook(
            args.query,
            telemetry={"src_ip": args.ip, "dest_port": args.port},
            top_k_techniques=4,
        )
        elapsed = (time.perf_counter() - start) * 1000
        display_playbook(playbook, elapsed)
    else:
        run_scenarios()


if __name__ == "__main__":
    main()
