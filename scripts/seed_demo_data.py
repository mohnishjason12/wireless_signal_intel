"""
scripts/seed_demo_data.py
-------------------------
Seeds the database with realistic demo signals for presentation.
Run AFTER starting the backend:
  python scripts/seed_demo_data.py
"""

import requests
import time
import random

API = "http://localhost:8000"

def seed():
    print("🌱 Seeding demo data …")
    
    # Run 3 WiFi scans
    for i in range(3):
        print(f"  WiFi scan {i+1}/3 …")
        try:
            r = requests.post(f"{API}/scan/wifi?use_real=false", timeout=15)
            data = r.json()
            threats = sum(1 for s in data.get("signals", []) if s.get("result") == "Threat")
            print(f"    → {data.get('count', 0)} networks, {threats} threats")
        except Exception as e:
            print(f"    ✗ {e}")
        time.sleep(1.5)

    # Run 2 Bluetooth scans
    for i in range(2):
        print(f"  Bluetooth scan {i+1}/2 …")
        try:
            r = requests.post(f"{API}/scan/bluetooth?use_real=false", timeout=15)
            data = r.json()
            threats = sum(1 for s in data.get("signals", []) if s.get("result") == "Threat")
            print(f"    → {data.get('count', 0)} devices, {threats} threats")
        except Exception as e:
            print(f"    ✗ {e}")
        time.sleep(1.5)

    # Fetch stats
    try:
        stats = requests.get(f"{API}/stats").json()
        print("\n📊 Database Stats:")
        for k, v in stats.items():
            print(f"  {k:25s}: {v}")
    except Exception as e:
        print(f"Stats error: {e}")

    print("\n✅ Demo data seeded! Open the Streamlit dashboard to view results.")

if __name__ == "__main__":
    seed()
