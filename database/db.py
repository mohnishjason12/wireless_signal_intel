"""
database/db.py
--------------
SQLite database initialization and ORM models.
Uses SQLAlchemy for clean, modular schema management.
"""

import sqlite3
from datetime import datetime
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "signals.db")


def get_connection():
    """Return a connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # enables dict-like access
    return conn


def init_db():
    """
    Initialize the database and create tables if they don't exist.
    
    Tables:
      - signals     : stores every detected signal (WiFi or Bluetooth)
      - predictions : stores AI classification results per signal
      - alerts      : stores flagged threats
    """
    conn = get_connection()
    cursor = conn.cursor()

    # --- signals table ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS signals (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            type      TEXT NOT NULL,          -- 'wifi' or 'bluetooth'
            ssid      TEXT,                   -- WiFi network name
            bssid     TEXT,                   -- MAC address
            rssi      REAL,                   -- signal strength in dBm
            channel   INTEGER,                -- WiFi channel
            security  TEXT,                   -- WPA2 / WPA3 / Open etc.
            device_name TEXT,                 -- Bluetooth device name
            metadata  TEXT,                   -- JSON blob for extras
            timestamp TEXT NOT NULL
        )
    """)

    # --- predictions table ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS predictions (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            signal_id  INTEGER NOT NULL,
            result     TEXT NOT NULL,         -- 'Normal' or 'Threat'
            confidence REAL NOT NULL,         -- 0.0 – 1.0
            timestamp  TEXT NOT NULL,
            FOREIGN KEY (signal_id) REFERENCES signals(id)
        )
    """)

    # --- alerts table ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            signal_id  INTEGER NOT NULL,
            alert_type TEXT NOT NULL,         -- e.g. 'Unknown Device', 'Evil Twin'
            severity   TEXT NOT NULL,         -- 'LOW', 'MEDIUM', 'HIGH'
            timestamp  TEXT NOT NULL,
            FOREIGN KEY (signal_id) REFERENCES signals(id)
        )
    """)

    conn.commit()
    conn.close()
    print(f"[DB] Database initialized at: {DB_PATH}")


def insert_signal(signal: dict) -> int:
    """Insert a detected signal and return its row id."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO signals (type, ssid, bssid, rssi, channel, security, device_name, metadata, timestamp)
        VALUES (:type, :ssid, :bssid, :rssi, :channel, :security, :device_name, :metadata, :timestamp)
    """, signal)
    signal_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return signal_id


def insert_prediction(prediction: dict):
    """Store an AI prediction result."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO predictions (signal_id, result, confidence, timestamp)
        VALUES (:signal_id, :result, :confidence, :timestamp)
    """, prediction)
    conn.commit()
    conn.close()


def insert_alert(alert: dict):
    """Log a threat alert."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO alerts (signal_id, alert_type, severity, timestamp)
        VALUES (:signal_id, :alert_type, :severity, :timestamp)
    """, alert)
    conn.commit()
    conn.close()


def fetch_recent_signals(limit: int = 50) -> list:
    """Fetch the most recent signals with their predictions."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.*, p.result, p.confidence
        FROM signals s
        LEFT JOIN predictions p ON p.signal_id = s.id
        ORDER BY s.id DESC
        LIMIT ?
    """, (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def fetch_recent_alerts(limit: int = 20) -> list:
    """Fetch the most recent threat alerts."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT a.*, s.type, s.ssid, s.bssid, s.device_name, s.rssi
        FROM alerts a
        JOIN signals s ON s.id = a.signal_id
        ORDER BY a.id DESC
        LIMIT ?
    """, (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def fetch_stats() -> dict:
    """Return aggregate stats for the dashboard."""
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) as total FROM signals")
    total_signals = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) as total FROM alerts")
    total_alerts = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) as total FROM signals WHERE type='wifi'")
    wifi_count = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) as total FROM signals WHERE type='bluetooth'")
    bt_count = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT COUNT(*) as total FROM predictions WHERE result='Threat'
    """)
    threat_count = cursor.fetchone()["total"]

    conn.close()
    return {
        "total_signals": total_signals,
        "total_alerts": total_alerts,
        "wifi_count": wifi_count,
        "bluetooth_count": bt_count,
        "threat_count": threat_count,
    }
