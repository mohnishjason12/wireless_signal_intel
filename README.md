# 📡 Wireless Signal Intelligence System (WSIS)
### AI-Powered Wireless Threat Detection — Academic Project

---

## 🎯 Overview

WSIS detects, classifies, and flags potential threats in nearby WiFi and Bluetooth signals using machine learning. It analyzes **signal metadata only** — it never attempts to decode encrypted communication content.

```
Input Signal → Detection → Feature Extraction → AI Model → Classification → Alert → Dashboard
```

---

## 📁 Project Structure

```
wireless_signal_intel/
│
├── backend/
│   ├── api.py          # FastAPI REST API server
│   ├── scanner.py      # WiFi + Bluetooth signal detection
│   └── features.py     # Feature engineering (signal → vector)
│
├── model/
│   └── train_model.py  # RandomForest training + inference
│
├── database/
│   └── db.py           # SQLite schema + CRUD helpers
│
├── frontend/
│   └── dashboard.py    # Streamlit dashboard UI
│
├── scripts/
│   ├── run_backend.py  # Backend launcher
│   └── seed_demo_data.py # Demo data seeder
│
├── logs/               # Auto-generated log files
├── data/               # Data exports (optional)
├── requirements.txt    # Python dependencies
└── README.md
```

---

## 💻 Setup (macOS)

### Prerequisites
- macOS 12+ (Monterey or later recommended)
- Python 3.10 or 3.11
- Terminal

### Step 1 — Clone / Download the project
```bash
cd ~/Desktop
# (place the wireless_signal_intel/ folder here)
cd wireless_signal_intel
```

### Step 2 — Create a virtual environment
```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3 — Install dependencies
```bash
pip install -r requirements.txt
```

### Step 4 — Train the AI model
```bash
python model/train_model.py
```
Expected output:
```
[Model] Training samples: 392  (Normal: 160, Threat: 232)
[Model] CV Accuracy: 0.985 ± 0.012
[Model] Saved to model/rf_model.pkl
```

---

## 🚀 Running the System

You need **two terminal windows**.

### Terminal 1 — Start the Backend API
```bash
source venv/bin/activate
python scripts/run_backend.py
```
The API will be live at: http://localhost:8000

### Terminal 2 — Start the Dashboard
```bash
source venv/bin/activate
streamlit run frontend/dashboard.py
```
The dashboard will open in your browser at: http://localhost:8501

### (Optional) Seed demo data
In a third terminal:
```bash
source venv/bin/activate
python scripts/seed_demo_data.py
```

---

## 🔧 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | Health check |
| POST | `/scan/wifi` | Trigger WiFi scan |
| POST | `/scan/bluetooth` | Trigger Bluetooth scan |
| POST | `/predict` | Predict on custom signal |
| GET | `/alerts` | Fetch threat alerts |
| GET | `/signals` | Fetch recent signals |
| GET | `/stats` | Dashboard statistics |
| DELETE | `/clear` | Reset database |

Interactive API docs: http://localhost:8000/docs

---

## 🧠 AI Model Details

**Algorithm:** RandomForestClassifier (200 trees)  
**Task:** Binary classification — `Normal` | `Threat`

**Feature Vector (9 features):**

| # | Feature | Description |
|---|---------|-------------|
| 0 | rssi_normalized | Signal strength scaled to [0,1] |
| 1 | is_wifi | 1 if WiFi signal |
| 2 | is_bluetooth | 1 if Bluetooth signal |
| 3 | is_open_network | 1 if no encryption (Open/WEP) |
| 4 | has_no_name | 1 if SSID/device name is empty |
| 5 | channel_is_unusual | 1 if non-standard WiFi channel |
| 6 | rssi_very_strong | 1 if RSSI > −50 dBm |
| 7 | rssi_very_weak | 1 if RSSI < −85 dBm |
| 8 | suspicious_keyword | 1 if name contains threat keywords |

---

## 🎓 Academic Context

### Why Encrypted Signals Cannot Be Decoded
Modern WPA2/WPA3 WiFi and BLE Bluetooth use AES-128/256 encryption with session keys negotiated during a private handshake. Without the session key, decoding is computationally infeasible, and attempting to do so is illegal under the CFAA, GDPR, and equivalent legislation.

### How AI Detects Threats Without Decoding
The system performs **behavioral and metadata analysis**:
- Open networks → easy eavesdropping vector
- Unnamed Bluetooth devices → potential covert beacons
- Unusual channels → evasion of monitoring tools  
- Suspiciously strong signal → rogue AP in close proximity
- Known threat keywords in SSIDs → evil-twin attacks

### Real-World Applications
- 🏢 Enterprise security (rogue AP detection)
- 🏙 Smart city RF monitoring
- 🛡 Defense / military passive intelligence
- 🏥 Medical IoT device protection
- ✈️ Airport / restricted zone monitoring

---

## 📝 Notes

- The system runs in **simulation mode by default** for reliable demo behavior.
- Enable "Use hardware scan" in the sidebar to attempt real scanning.
- WiFi hardware scan requires the `airport` binary (pre-installed on macOS).
- Bluetooth scanning requires macOS Bluetooth permissions for the terminal.
- All data is stored locally in `database/signals.db` (SQLite).
