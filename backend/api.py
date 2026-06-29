"""
backend/api.py
--------------
FastAPI Backend Server

Endpoints:
  GET  /              → health check
  POST /scan/wifi     → trigger WiFi scan → store → predict → return results
  POST /scan/bluetooth → trigger BT scan → store → predict → return results
  POST /predict       → predict on a raw signal payload (no DB)
  GET  /alerts        → fetch recent threat alerts
  GET  /signals       → fetch recent signals with predictions
  GET  /stats         → aggregate dashboard statistics
  DELETE /clear       → clear all database records (demo reset)

Run with:
  uvicorn backend.api:app --reload --port 8000
"""

import sys
import os

# Ensure project root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from datetime import datetime
import json
import logging

from backend.scanner  import scan_wifi, scan_bluetooth
from backend.features import extract_features
from model.train_model import predict, load_model
from database.db       import (
    init_db, insert_signal, insert_prediction, insert_alert,
    fetch_recent_signals, fetch_recent_alerts, fetch_stats,
    get_connection,
)

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs", "api.log"),
            mode="a"
        ),
    ]
)
logger = logging.getLogger("wsis")

# ── FastAPI App ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="Wireless Signal Intelligence System",
    description="AI-powered wireless threat detection API",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize DB and pre-load model on startup
@app.on_event("startup")
async def startup():
    init_db()
    load_model()  # pre-warm model cache
    logger.info("WSIS API started")


# ── Helpers ───────────────────────────────────────────────────────────────────

ALERT_RULES = {
    "Open Network"        : ("is_open_network",   "HIGH"),
    "Unknown Device"      : ("has_no_name",        "MEDIUM"),
    "Suspicious Keyword"  : ("suspicious_keyword", "HIGH"),
    "Unusual Channel"     : ("channel_is_unusual", "LOW"),
    "Very Strong Signal"  : ("rssi_very_strong",   "MEDIUM"),
    "Very Weak Signal"    : ("rssi_very_weak",      "LOW"),
}

FEATURE_IDX = {
    "rssi_normalized"  : 0,
    "is_wifi"          : 1,
    "is_bluetooth"     : 2,
    "is_open_network"  : 3,
    "has_no_name"      : 4,
    "channel_is_unusual": 5,
    "rssi_very_strong" : 6,
    "rssi_very_weak"   : 7,
    "suspicious_keyword": 8,
}


def _process_signals(signals: list[dict]) -> list[dict]:
    """
    For each signal:
      1. Store in DB
      2. Extract features
      3. Predict
      4. Store prediction
      5. Store alert if Threat
      6. Attach prediction result to the returned dict
    """
    enriched = []
    for sig in signals:
        # Store signal
        signal_id = insert_signal(sig)

        # Feature extraction + prediction
        fv     = extract_features(sig)
        result = predict(fv)

        # Store prediction
        insert_prediction({
            "signal_id" : signal_id,
            "result"    : result["result"],
            "confidence": result["confidence"],
            "timestamp" : datetime.now().isoformat(),
        })

        # Create alert if Threat
        if result["result"] == "Threat":
            # Determine most salient alert type
            alert_type, severity = "Anomaly Detected", "MEDIUM"
            sig_type = sig.get("type", "wifi")
            for label, (feat_key, sev) in ALERT_RULES.items():
                # Skip WiFi-only rules for Bluetooth signals
                if sig_type == "bluetooth" and feat_key in ("is_open_network", "channel_is_unusual"):
                    continue
                if fv[FEATURE_IDX[feat_key]] == 1:
                    alert_type = label
                    severity   = sev
                    break

            insert_alert({
                "signal_id" : signal_id,
                "alert_type": alert_type,
                "severity"  : severity,
                "timestamp" : datetime.now().isoformat(),
            })
            logger.warning(
                f"[THREAT] {sig.get('type','?').upper()} | "
                f"{sig.get('ssid') or sig.get('device_name','?')} | "
                f"{alert_type} | conf={result['confidence']}"
            )

        enriched.append({
            **sig,
            "signal_id" : signal_id,
            "result"    : result["result"],
            "confidence": result["confidence"],
            "features"  : fv,
        })

    return enriched


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/")
def health():
    return {"status": "online", "service": "Wireless Signal Intelligence System"}


@app.post("/scan/wifi")
def scan_wifi_endpoint(use_real: bool = False):
    """
    Trigger a WiFi scan.
    Set use_real=true to attempt hardware scan (requires airport utility + permissions).
    Default uses simulation for reliable demo behavior.
    """
    logger.info("WiFi scan triggered")
    try:
        signals  = scan_wifi(use_real=use_real)
        enriched = _process_signals(signals)
        return {
            "status" : "ok",
            "count"  : len(enriched),
            "signals": enriched,
        }
    except Exception as e:
        logger.error(f"WiFi scan error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/scan/bluetooth")
def scan_bluetooth_endpoint(use_real: bool = False):
    """
    Trigger a Bluetooth scan.
    Set use_real=true to use bleak BLE scanning (requires macOS Bluetooth permissions).
    """
    logger.info("Bluetooth scan triggered")
    try:
        signals  = scan_bluetooth(use_real=use_real)
        enriched = _process_signals(signals)
        return {
            "status" : "ok",
            "count"  : len(enriched),
            "signals": enriched,
        }
    except Exception as e:
        logger.error(f"BT scan error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


class SignalPayload(BaseModel):
    type       : str
    ssid       : Optional[str] = None
    bssid      : Optional[str] = None
    rssi       : Optional[float] = -70
    channel    : Optional[int]  = None
    security   : Optional[str] = None
    device_name: Optional[str] = None


@app.post("/predict")
def predict_endpoint(payload: SignalPayload):
    """Run AI prediction on a manually provided signal (no DB write)."""
    sig = payload.dict()
    fv  = extract_features(sig)
    res = predict(fv)
    return {"features": fv, **res}


@app.get("/alerts")
def get_alerts(limit: int = 20):
    """Fetch recent threat alerts."""
    return {"alerts": fetch_recent_alerts(limit)}


@app.get("/signals")
def get_signals(limit: int = 50):
    """Fetch recent signals with predictions."""
    return {"signals": fetch_recent_signals(limit)}


@app.get("/stats")
def get_stats():
    """Return aggregate statistics for the dashboard."""
    return fetch_stats()


@app.delete("/clear")
def clear_database():
    """Clear all records (useful for demo reset)."""
    conn = get_connection()
    conn.execute("DELETE FROM alerts")
    conn.execute("DELETE FROM predictions")
    conn.execute("DELETE FROM signals")
    conn.commit()
    conn.close()
    logger.info("Database cleared")
    return {"status": "cleared"}
