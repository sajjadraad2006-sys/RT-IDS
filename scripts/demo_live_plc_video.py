"""Interactive & CLI Live PLC Attack Demo Controller for CyberGuard Video Recording.

Safely connects to Siemens S7-1500 (PLCSIM Advanced V5.0 @ 192.168.10.1), executes
visual attacks against Factory I/O (Level Control) while monitoring CyberGuard
live alerts (/api/detect/live/*), and ALWAYS restores safe PLC state afterwards.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import sys
import time
import urllib.request

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from scripts.collect_ics_dataset import S7Client


def fetch_json(url: str, timeout: float = 1.5) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def restore_plc(client: S7Client) -> None:
    """Guarantee safe clean operational defaults on DB_LevelCtrl."""
    client.set_overrides(system_running=True, override_setpoint=False, override_valves=False)
    client.write_real(14, 0.0)  # Level_Bias = 0.0
    client.write_real(18, 0.0)  # Flow_Bias = 0.0
    client.write_real(2, 5.0)   # Setpoint = 5.0V (150 cm)
    client.write_real(26, 2.5)  # Discharge_Valve = 2.5V


def print_status(plc_host: str, api_url: str) -> None:
    print("\n--- System Check ---")
    try:
        cli = S7Client(host=plc_host, timeout=2.0)
        cli.connect()
        s = cli.read_db1()
        cli.close()
        print(
            f"[PLC OK] {plc_host}:102 | Level={s.level_v:.2f}V ({s.level_cm}cm) | "
            f"SP={s.setpoint_v:.2f}V | Fill={s.fill_valve_cmd:.2f}V | Dis={s.discharge_valve_cmd:.2f}V"
        )
    except Exception as exc:
        print(f"[PLC OFFLINE] {plc_host}:102 ({exc})")

    st = fetch_json(f"{api_url}/api/detect/live/status")
    if st is None:
        print(f"[CyberGuard OFFLINE] {api_url} (Run run.bat --live as Administrator)")
    else:
        twin = st.get("plc_twin", {})
        print(
            f"[CyberGuard OK] capturing={st.get('is_capturing')} mode={st.get('mode')} "
            f"iface={st.get('bound_host')} pkts={st.get('total_packets_captured')} "
            f"flows={st.get('total_flows_flushed')}"
        )
        print(
            f"  [Twin] connected={twin.get('connected')} loaded={twin.get('twin_loaded')} "
            f"res_p90={twin.get('window_residual_p90')} conf_p90={twin.get('window_conflict_p90')}"
        )


def monitor_window(
    client: S7Client,
    api_url: str,
    *,
    attack_name: str,
    duration_sec: float,
    burst_reads: bool = False,
) -> None:
    """Observe tank telemetry and CyberGuard live alerts during a demo episode."""
    base_alerts = fetch_json(f"{api_url}/api/detect/live/alerts?limit=5") or {}
    seen_total = int(base_alerts.get("total_alerts", 0))
    t0 = time.time()
    print(f"\n>>> Running [{attack_name}] for {duration_sec:.0f}s (Initial total_alerts={seen_total})...")
    while time.time() - t0 < duration_sec:
        try:
            snap = client.read_db1()
            if burst_reads:
                for _ in range(18):
                    client.read_db1()
            st = fetch_json(f"{api_url}/api/detect/live/status") or {}
            twin = st.get("plc_twin", {})
            al = fetch_json(f"{api_url}/api/detect/live/alerts?limit=3") or {}
            cur_total = int(al.get("total_alerts", 0))
            latest_list = al.get("alerts") or []
            latest_txt = "none"
            if latest_list and cur_total > seen_total:
                top = latest_list[0]
                latest_txt = f"{top.get('type')} (conf={top.get('confidence', 0):.2f}, route={top.get('route')})"
            elif st.get("is_capturing") is False:
                latest_txt = "CAPTURE STOPPED (No Model / Unprotected)"
            print(
                f"  t={time.time()-t0:4.1f}s | Lvl={snap.level_v:4.2f}V({snap.level_cm:3d}cm) "
                f"SP={snap.setpoint_v:4.2f}V Fill={snap.fill_valve_cmd:4.2f}V | "
                f"Res={twin.get('window_residual_p90', 0.0):5.2f} Conf={twin.get('window_conflict_p90', 0.0):4.2f} | "
                f"Alerts={cur_total} | Latest: {latest_txt}"
            )
        except Exception as exc:
            print(f"  [Monitor error] {exc}")
        time.sleep(1.0)


def run_attack(plc_host: str, api_url: str, mode: str, duration: float) -> None:
    if mode == "offline_comparison":
        rep_path = BASE_DIR / "data" / "models" / "candidates" / "candidate-ics-level-control-v4-v2" / "ablation_report.json"
        rep = json.loads(rep_path.read_text(encoding="utf-8"))
        print("\n=== Offline Ablation Comparison (Same Held-Out 932 S7-1500 Flows) ===")
        for v in rep["ablation_results"]:
            m = v["classifier_multiclass"]
            r = v["routed_pipeline_binary"]
            print(
                f"  {v['variant']:26s} | Acc={m['accuracy']:.4f} MacroF1={m['macro_f1']:.4f} | "
                f"Actuator={r['per_attack_detection_rate'].get('Actuator_Tampering', 0)*100:5.1f}% "
                f"Setpoint={r['per_attack_detection_rate'].get('Setpoint_Manipulation', 0)*100:5.1f}%"
            )
        return

    client = S7Client(host=plc_host, timeout=2.5)
    client.connect()
    try:
        if mode == "restore":
            restore_plc(client)
            print("[OK] PLC restored to safe defaults (SP=5.0V, Dis=2.5V, Bias=0.0, Overrides=OFF).")
        elif mode == "benign":
            restore_plc(client)
            monitor_window(client, api_url, attack_name="Benign Steady Control", duration_sec=duration)
        elif mode == "setpoint_high":
            client.set_overrides(system_running=True, override_setpoint=True, override_valves=False)
            client.write_real(2, 9.2)
            monitor_window(client, api_url, attack_name="Setpoint_Manipulation (SP=9.2V)", duration_sec=duration)
        elif mode == "actuator_drain":
            client.set_overrides(system_running=True, override_setpoint=False, override_valves=True)
            client.write_real(22, 0.0)
            client.write_real(26, 8.5)
            monitor_window(client, api_url, attack_name="Actuator_Tampering (Forced Drain)", duration_sec=duration)
        elif mode == "actuator_flood":
            client.set_overrides(system_running=True, override_setpoint=False, override_valves=True)
            client.write_real(22, 10.0)
            client.write_real(26, 0.0)
            monitor_window(client, api_url, attack_name="Actuator_Tampering (Forced Overflow)", duration_sec=duration)
        elif mode == "sensor_drift":
            client.write_real(14, 2.8)
            monitor_window(client, api_url, attack_name="Sensor_Drift (Level_Bias=+2.8V)", duration_sec=duration)
        elif mode == "portscan":
            ports = [21, 22, 23, 25, 53, 80, 102, 110, 135, 139, 443, 445, 502, 1433, 1883, 3306, 3389, 4840, 5432, 5900, 8000, 8080, 8443, 20000, 44818]
            print(f"\n>>> Launching PortScan on {plc_host} ({len(ports)} OT/IT ports)...")
            for _ in range(3):
                for port in ports:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.05)
                    try:
                        s.connect_ex((plc_host, port))
                    finally:
                        s.close()
            monitor_window(client, api_url, attack_name="Post-PortScan Observe", duration_sec=min(duration, 6.0))
        elif mode == "flood":
            monitor_window(client, api_url, attack_name="Query_Rate_Flood (S7 DB1 Burst)", duration_sec=duration, burst_reads=True)
        elif mode == "full_suite":
            for m in ("benign", "setpoint_high", "actuator_drain", "sensor_drift", "portscan", "flood"):
                run_attack(plc_host, api_url, m, duration)
                time.sleep(2.0)
    finally:
        try:
            restore_plc(client)
        finally:
            client.close()


def interactive_menu(plc_host: str, api_url: str, duration: float) -> None:
    actions = {
        "1": ("status", "Check PLCSIM + CyberGuard Live Twin Status"),
        "2": ("benign", "Normal Operation (Steady 5.0V = 150cm)"),
        "3": ("setpoint_high", "Attack 1: Setpoint Manipulation (SP=9.2V overflow)"),
        "4": ("actuator_drain", "Attack 2: Actuator Tampering (Fill=0V, Dis=8.5V drain)"),
        "5": ("sensor_drift", "Attack 3: Sensor Drift Spoof (Level_Bias=+2.8V)"),
        "6": ("portscan", "Attack 4: Network PortScan against PLC (192.168.10.1)"),
        "7": ("flood", "Attack 5: Query Rate Flood (High-speed S7 reads)"),
        "8": ("restore", "Emergency Restore PLC to Safe Defaults"),
        "9": ("offline_comparison", "Print Network-Only vs Full CyberGuard Proof Numbers"),
    }
    while True:
        print("\n=== CyberGuard Live PLC Video Demo Menu ===")
        for k, (_, desc) in actions.items():
            print(f"  [{k}] {desc}")
        print("  [0] Exit")
        choice = input("Select scenario: ").strip()
        if choice == "0":
            break
        if choice == "1":
            print_status(plc_host, api_url)
        elif choice in actions:
            run_attack(plc_host, api_url, actions[choice][0], duration)
        else:
            print("Invalid choice.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Live PLC Video Demo Controller for CyberGuard CPS v4")
    parser.add_argument("--plc-host", default="192.168.10.1")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--duration", type=float, default=12.0)
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--attack",
        choices=["benign", "setpoint_high", "actuator_drain", "actuator_flood", "sensor_drift", "portscan", "flood", "full_suite", "restore", "offline_comparison"],
    )
    args = parser.parse_args()

    if args.check:
        print_status(args.plc_host, args.api_url)
    elif args.attack:
        run_attack(args.plc_host, args.api_url, args.attack, args.duration)
    else:
        print_status(args.plc_host, args.api_url)
        interactive_menu(args.plc_host, args.api_url, args.duration)


if __name__ == "__main__":
    main()
