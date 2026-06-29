"""
backend/features.py
-------------------
Feature Engineering Pipeline

Converts raw signal dictionaries into numeric feature vectors
suitable for scikit-learn models.

Feature vector layout (9 features):
  [0]  rssi_normalized      – RSSI scaled to [0, 1]
  [1]  is_wifi              – 1 if WiFi, 0 if Bluetooth
  [2]  is_bluetooth         – 1 if Bluetooth, 0 if WiFi
  [3]  is_open_network      – 1 if WiFi security is "Open" or "WEP"
  [4]  has_no_name          – 1 if SSID/device_name is empty/None
  [5]  channel_is_unusual   – 1 if WiFi channel is non-standard
  [6]  rssi_very_strong     – 1 if RSSI > -50 dBm (suspiciously close)
  [7]  rssi_very_weak       – 1 if RSSI < -85 dBm (edge / rogue AP)
  [8]  suspicious_keyword   – 1 if name contains suspicious keywords
"""

import re

# Known suspicious keywords in SSIDs / device names
SUSPICIOUS_KEYWORDS = [
    "evil", "hack", "rogue", "free_public", "pineapple",
    "mitm", "intercept", "spy", "uart", "esp32", "beacon",
    "clone", "fake", "twin", "attack",
]

# Standard WiFi channels (2.4 GHz: 1,6,11 | 5 GHz: 36,40,44,48,149,153,157,161)
STANDARD_CHANNELS = {1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161}

# RSSI normalization range (dBm)
RSSI_MIN = -100.0
RSSI_MAX = -20.0


def _normalize_rssi(rssi: float) -> float:
    """Scale RSSI from [RSSI_MIN, RSSI_MAX] to [0, 1]."""
    rssi = max(RSSI_MIN, min(RSSI_MAX, rssi or RSSI_MIN))
    return (rssi - RSSI_MIN) / (RSSI_MAX - RSSI_MIN)


def _has_suspicious_keyword(text: str) -> int:
    """Return 1 if any suspicious keyword appears in the text."""
    if not text:
        return 0
    text_lower = text.lower()
    return int(any(kw in text_lower for kw in SUSPICIOUS_KEYWORDS))


def extract_features(signal: dict) -> list[float]:
    """
    Convert a single signal dict into a 9-element feature vector.
    
    Parameters
    ----------
    signal : dict
        A signal record (from scanner.py or database).

    Returns
    -------
    list[float]
        Numeric feature vector for the ML model.
    """
    sig_type    = (signal.get("type") or "").lower()
    rssi        = signal.get("rssi") or RSSI_MIN
    security    = (signal.get("security") or "").lower()
    ssid        = signal.get("ssid") or ""
    device_name = signal.get("device_name") or ""
    channel     = signal.get("channel")

    combined_name = f"{ssid} {device_name}".strip()

    f0_rssi_norm      = _normalize_rssi(rssi)
    f1_is_wifi        = int(sig_type == "wifi")
    f2_is_bluetooth   = int(sig_type == "bluetooth")
    f3_is_open        = int(security in ("open", "wep", "none", ""))
    f4_has_no_name    = int(combined_name.strip() == "")
    f5_unusual_ch     = int(
        sig_type == "wifi" and
        channel is not None and
        int(channel) not in STANDARD_CHANNELS
    )
    f6_very_strong    = int(rssi > -50)
    f7_very_weak      = int(rssi < -85)
    f8_suspicious_kw  = _has_suspicious_keyword(combined_name)

    return [
        f0_rssi_norm,
        f1_is_wifi,
        f2_is_bluetooth,
        f3_is_open,
        f4_has_no_name,
        f5_unusual_ch,
        f6_very_strong,
        f7_very_weak,
        f8_suspicious_kw,
    ]


FEATURE_NAMES = [
    "rssi_normalized",
    "is_wifi",
    "is_bluetooth",
    "is_open_network",
    "has_no_name",
    "channel_is_unusual",
    "rssi_very_strong",
    "rssi_very_weak",
    "suspicious_keyword",
]
