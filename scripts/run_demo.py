"""
scripts/run_demo.py
-------------------
Standalone demo script that runs the full WSIS pipeline
WITHOUT needing the FastAPI server running.

Useful for quick presentations or environments where
running two servers is inconvenient.

Usage:
  python scripts/run_demo.py
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from datetime import datetime
from backend.scanner import scan_wifi_simulated, scan_bluetooth_simulated
from backend.features import extract_features, FEATURE_NAMES
from model.train_model import predict, load_model
from database.db import (
    init_db, insert_signal, insert_prediction, insert_alert,
    fetch_recent_signals, fetch_recent_alerts, fetch_stats, get_connection
)
import json

# ANSI colors for terminal output
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"
DIM    = "\033[2m"

ALERT_RULES = {
    "Open Network"       : (3, "HIGH"),
    "Unknown Device"     : (4, "MEDIUM"),
    "Suspicious Keyword" : (8, "HIGH"),
    "Unusual Channel"    : (5, "LOW"),
    "Very Strong Signal" : (6, "MEDIUM"),
    "Very Weak Signal"   : (7, "LOW"),
}

SEV_COLOR = {"HIGH": RED, "MEDIUM": YELLOW, "LOW": CYAN}


def print_banner():
    print(f"""
{BOLD}{CYAN}╔══════════════════════════════════════════════════════════╗
║     📡  WIRELESS SIGNAL INTELLIGENCE SYSTEM  v1.0        ║
║     AI-Powered Threat Detection — Academic Demo           ║
╚══════════════════════════════════════════════════════════╝{RESET}
""")


def print_signal(sig, result, fv):
    name  = sig.get("ssid") or sig.get("device_name") or "(unnamed)"
    stype = sig.get("type", "?").upper()
    rssi  = sig.get("rssi", 0)
    sec   = sig.get("security") or "—"
    conf  = result["confidence"]
    res   = result["result"]

    color = RED if res == "Threat" else GREEN
    badge = f"{color}[{res.upper():6s}]{RESET}"
    conf_str = f"{conf*100:.1f}%"

    print(f"  {badge} {BOLD}{name:<28}{RESET} | {stype:9s} | RSSI:{rssi:4d}dBm | Sec:{sec:<12s} | Conf:{conf_str}")


def run_scan(scan_fn, scan_type, n):
    print(f"\n{BOLD}{CYAN}── {scan_type} Scan {'─'*40}{RESET}")
    signals = scan_fn(n)
    threats = []

    for sig in signals:
        fv     = extract_features(sig)
        result = predict(fv)
        print_signal(sig, result, fv)

        # Store in DB
        signal_id = insert_signal(sig)
        insert_prediction({
            "signal_id" : signal_id,
            "result"    : result["result"],
            "confidence": result["confidence"],
            "timestamp" : datetime.now().isoformat(),
        })

        # Generate alert
        if result["result"] == "Threat":
            alert_type, severity = "Anomaly Detected", "MEDIUM"
            sig_type = sig.get("type", "wifi")
            for label, (feat_idx, sev) in ALERT_RULES.items():
                # Skip WiFi-only rules for Bluetooth
                if sig_type == "bluetooth" and label in ("Open Network", "Unusual Channel"):
                    continue
                if fv[feat_idx] == 1:
                    alert_type = label
                    severity   = sev
                    break
            insert_alert({
                "signal_id" : signal_id,
                "alert_type": alert_type,
                "severity"  : severity,
                "timestamp" : datetime.now().isoformat(),
            })
            threats.append((sig, result, alert_type, severity))

    return threats


def print_alerts(all_threats):
    if not all_threats:
        print(f"\n{GREEN}✅  No threats detected.{RESET}")
        return

    print(f"\n{BOLD}{RED}╔══════════════════════════════════════════════════╗")
    print(f"║  🚨  THREAT ALERTS ({len(all_threats)} detected){'':>23}║")
    print(f"╚══════════════════════════════════════════════════╝{RESET}")

    for sig, result, alert_type, severity in all_threats:
        name  = sig.get("ssid") or sig.get("device_name") or "(unnamed)"
        stype = sig.get("type", "?").upper()
        color = SEV_COLOR.get(severity, RESET)
        icon  = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}.get(severity, "⚪")
        print(f"  {icon} {color}{severity:6s}{RESET} | {alert_type:<22s} | {stype:9s} | {name}")


def print_stats():
    stats = fetch_stats()
    print(f"""
{BOLD}{CYAN}── Summary Statistics {'─'*38}{RESET}
  Total Signals   : {stats['total_signals']}
  WiFi Networks   : {stats['wifi_count']}
  BT Devices      : {stats['bluetooth_count']}
  Threats Found   : {RED}{stats['threat_count']}{RESET}
  Alerts Raised   : {YELLOW}{stats['total_alerts']}{RESET}
""")


def main():
    print_banner()

    # Init
    init_db()
    print(f"{DIM}[*] Database initialized{RESET}")

    print(f"{DIM}[*] Loading AI model …{RESET}")
    load_model()
    print(f"{DIM}[*] Model ready — RandomForestClassifier{RESET}")

    all_threats = []

    # WiFi scan
    all_threats += run_scan(scan_wifi_simulated, "WiFi", n=10)

    # Bluetooth scan
    all_threats += run_scan(scan_bluetooth_simulated, "Bluetooth", n=8)

    # Print alerts
    print_alerts(all_threats)

    # Print stats
    print_stats()

    print(f"{DIM}Signals saved to: database/signals.db{RESET}")
    print(f"{DIM}To view the full dashboard, run the Streamlit app.{RESET}\n")


if __name__ == "__main__":
    main()
