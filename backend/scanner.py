"""
backend/scanner.py
------------------
Signal detection layer for WiFi and Bluetooth.

On macOS:
  - WiFi  : Uses the `airport` command-line tool (built-in).
  - Bluetooth: Uses the `bleak` library (async BLE scanning).

If hardware access fails or the tool is unavailable, the module
falls back to a realistic simulated dataset so the demo always works.
"""

import subprocess
import asyncio
import json
import random
import string
from datetime import datetime

# ── Simulated data pools ──────────────────────────────────────────────────────

SIMULATED_SSIDS = [
    "HomeNetwork_5G", "CafeWiFi", "NETGEAR_Guest", "AndroidHotspot",
    "iPhone_Hotspot", "TP-LINK_Office", "Hidden Network",
    "FREE_PUBLIC_WIFI",          # suspicious – no auth needed
    "xfinitywifi",
    "Evil_Twin_Attack",          # obvious threat name for demo
    "ATT-Router-5G", "Spectrum-Guest",
]

SIMULATED_BSSIDS = [
    f"{':'.join([''.join(random.choices('0123456789ABCDEF', k=2)) for _ in range(6)])}"
    for _ in range(20)
]

SECURITY_TYPES = ["WPA2", "WPA3", "WPA2-Enterprise", "Open", "WEP", "WPA"]

BT_DEVICE_NAMES = [
    "AirPods Pro", "Samsung Galaxy Buds", "Mi Band 7",
    "Apple Watch", "Logitech MX Keys", "Unknown Device",
    "", "", "",                  # empty = unknown = higher threat score
    "ESP32_Beacon",              # suspicious embedded device
    "UART_Bridge",               # suspicious
]


# ── WiFi Scanner ──────────────────────────────────────────────────────────────

def scan_wifi_real() -> list[dict]:
    """
    Attempt a real WiFi scan using macOS `airport` utility.
    Returns a list of network dicts or raises an exception.
    
    The airport binary lives at:
      /System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport
    """
    airport_path = (
        "/System/Library/PrivateFrameworks/Apple80211.framework"
        "/Versions/Current/Resources/airport"
    )
    try:
        result = subprocess.run(
            [airport_path, "-s"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            raise RuntimeError("airport returned non-zero exit code")

        networks = []
        lines = result.stdout.strip().split("\n")
        if len(lines) < 2:
            return []

        # Skip header line
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 7:
                continue
            try:
                # airport output columns: SSID, BSSID, RSSI, Channel, HT, CC, Security
                ssid    = parts[0]
                bssid   = parts[1]
                rssi    = int(parts[2])
                channel = int(parts[3].split(",")[0])
                security = " ".join(parts[6:]) if len(parts) > 6 else "Unknown"

                networks.append({
                    "type"     : "wifi",
                    "ssid"     : ssid,
                    "bssid"    : bssid,
                    "rssi"     : rssi,
                    "channel"  : channel,
                    "security" : security,
                    "device_name": None,
                    "metadata" : json.dumps({"source": "airport"}),
                    "timestamp": datetime.now().isoformat(),
                })
            except (ValueError, IndexError):
                continue

        return networks

    except Exception as e:
        raise RuntimeError(f"Real WiFi scan failed: {e}")


def scan_wifi_simulated(n: int = 10) -> list[dict]:
    """Generate realistic simulated WiFi scan results for demo fallback."""
    networks = []
    seen_ssids = set()

    for _ in range(n):
        ssid = random.choice(SIMULATED_SSIDS)
        if ssid in seen_ssids:
            continue
        seen_ssids.add(ssid)

        # Evil twin / rogue AP heuristics
        is_suspicious = (
            "Evil" in ssid or
            ssid == "" or
            ssid == "FREE_PUBLIC_WIFI" or
            "UART" in ssid
        )
        security = "Open" if is_suspicious else random.choice(SECURITY_TYPES)
        rssi = random.randint(-90, -30) if not is_suspicious else random.randint(-60, -40)

        networks.append({
            "type"      : "wifi",
            "ssid"      : ssid,
            "bssid"     : random.choice(SIMULATED_BSSIDS),
            "rssi"      : rssi,
            "channel"   : random.choice([1, 6, 11, 36, 40, 44, 48, 149, 157]),
            "security"  : security,
            "device_name": None,
            "metadata"  : json.dumps({"source": "simulated"}),
            "timestamp" : datetime.now().isoformat(),
        })

    return networks


def scan_wifi(use_real: bool = True) -> list[dict]:
    """
    Primary WiFi scan function.
    Tries real scan first; falls back to simulation on any failure.
    """
    if use_real:
        try:
            networks = scan_wifi_real()
            if networks:
                return networks
        except Exception as e:
            print(f"[WiFi] Hardware scan unavailable ({e}). Using simulated data.")

    return scan_wifi_simulated()


# ── Bluetooth Scanner ─────────────────────────────────────────────────────────

async def _ble_scan_async(duration: float = 5.0) -> list[dict]:
    """
    Async BLE device discovery using the `bleak` library.
    Raises ImportError if bleak is not installed.
    """
    try:
        from bleak import BleakScanner
    except ImportError:
        raise ImportError("bleak not installed")

    devices = await BleakScanner.discover(timeout=duration)
    results = []
    for d in devices:
        results.append({
            "type"       : "bluetooth",
            "ssid"       : None,
            "bssid"      : d.address,
            "rssi"       : d.rssi,
            "channel"    : None,
            "security"   : None,
            "device_name": d.name or "",
            "metadata"   : json.dumps({"source": "bleak", "details": str(d.details)}),
            "timestamp"  : datetime.now().isoformat(),
        })
    return results


def scan_bluetooth_simulated(n: int = 8) -> list[dict]:
    """Generate realistic simulated Bluetooth scan results."""
    devices = []
    for _ in range(n):
        name = random.choice(BT_DEVICE_NAMES)
        mac  = ":".join(["".join(random.choices("0123456789ABCDEF", k=2)) for _ in range(6)])
        rssi = random.randint(-95, -45)

        devices.append({
            "type"       : "bluetooth",
            "ssid"       : None,
            "bssid"      : mac,
            "rssi"       : rssi,
            "channel"    : None,
            "security"   : None,
            "device_name": name,
            "metadata"   : json.dumps({"source": "simulated"}),
            "timestamp"  : datetime.now().isoformat(),
        })
    return devices


def scan_bluetooth(use_real: bool = True) -> list[dict]:
    """
    Primary Bluetooth scan function.
    Attempts real BLE scan; falls back to simulation.
    """
    if use_real:
        try:
            loop = asyncio.new_event_loop()
            devices = loop.run_until_complete(_ble_scan_async(duration=5.0))
            loop.close()
            if devices:
                return devices
        except Exception as e:
            print(f"[BT] Hardware scan unavailable ({e}). Using simulated data.")

    return scan_bluetooth_simulated()
