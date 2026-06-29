"""
frontend/dashboard.py
---------------------
Streamlit Dashboard — Wireless Signal Intelligence System

Displays:
  - Live scan controls (WiFi + Bluetooth)
  - Signal table with threat highlighting
  - Threat alert feed with severity badges
  - Signal strength time series chart
  - Device type distribution pie chart
  - System statistics

Run with:
  streamlit run frontend/dashboard.py
"""

import os
import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import time
import json

# ── Config ────────────────────────────────────────────────────────────────────
# Local default; set API_BASE in Streamlit Cloud secrets when deployed.
API_BASE = os.getenv("API_BASE", "http://localhost:8000").rstrip("/")

st.set_page_config(
    page_title="WSIS — Wireless Signal Intelligence",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
  /* Main background */
  .stApp { background-color: #0a0f1e; color: #e0e6ff; }

  /* Sidebar */
  [data-testid="stSidebar"] { background-color: #0d1530; border-right: 1px solid #1e2d5a; }

  /* Title gradient */
  .main-title {
    font-family: 'Courier New', monospace;
    font-size: 2.4rem;
    font-weight: 800;
    background: linear-gradient(90deg, #00d4ff, #7b61ff, #ff6b6b);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin-bottom: 0;
  }
  .subtitle {
    color: #4a6fa5;
    font-family: monospace;
    font-size: 0.85rem;
    letter-spacing: 0.15em;
    margin-top: 0;
    margin-bottom: 1.5rem;
  }

  /* Stat cards */
  .stat-card {
    background: linear-gradient(135deg, #0d1530, #162040);
    border: 1px solid #1e3060;
    border-radius: 12px;
    padding: 1rem 1.2rem;
    text-align: center;
  }
  .stat-value { font-size: 2rem; font-weight: 700; color: #00d4ff; font-family: monospace; }
  .stat-label { font-size: 0.75rem; color: #4a6fa5; letter-spacing: 0.1em; text-transform: uppercase; }

  /* Threat badge */
  .badge-threat {
    background-color: #ff2d55;
    color: white;
    padding: 2px 10px;
    border-radius: 20px;
    font-size: 0.75rem;
    font-weight: 700;
  }
  .badge-normal {
    background-color: #00c853;
    color: white;
    padding: 2px 10px;
    border-radius: 20px;
    font-size: 0.75rem;
    font-weight: 700;
  }

  /* Alert severity */
  .sev-high   { color: #ff2d55; font-weight: 700; }
  .sev-medium { color: #ff9500; font-weight: 700; }
  .sev-low    { color: #ffd60a; font-weight: 600; }

  /* Signal row highlight */
  .threat-row { background-color: rgba(255,45,85,0.08) !important; }

  /* Divider */
  .section-divider {
    border: none;
    border-top: 1px solid #1e2d5a;
    margin: 1.5rem 0;
  }
  
  /* Button override */
  .stButton > button {
    background: linear-gradient(135deg, #1e3a8a, #7c3aed);
    color: white;
    border: none;
    border-radius: 8px;
    font-weight: 600;
    letter-spacing: 0.05em;
  }
  .stButton > button:hover {
    background: linear-gradient(135deg, #2563eb, #8b5cf6);
  }
</style>
""", unsafe_allow_html=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def api_get(path: str, default=None):
    try:
        r = requests.get(f"{API_BASE}{path}", timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.sidebar.error(f"API error: {e}")
        return default


def api_post(path: str):
    try:
        r = requests.post(f"{API_BASE}{path}", timeout=30)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"API error: {e}")
        return None


def severity_icon(sev: str) -> str:
    return {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}.get(sev, "⚪")


def result_badge(result: str) -> str:
    if result == "Threat":
        return '<span class="badge-threat">⚠ THREAT</span>'
    return '<span class="badge-normal">✓ NORMAL</span>'


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 📡 WSIS Controls")
    st.markdown("---")

    st.markdown("### 🔍 Scan Controls")
    
    col1, col2 = st.columns(2)
    with col1:
        wifi_btn = st.button("📶 Scan WiFi", use_container_width=True)
    with col2:
        bt_btn = st.button("🔵 Scan BT", use_container_width=True)

    st.markdown("---")
    
    auto_refresh = st.checkbox("⏱ Auto-refresh (10s)", value=False)
    show_real    = st.checkbox("🛰 Use hardware scan", value=False,
                               help="Requires airport/bleak + system permissions")

    st.markdown("---")
    st.markdown("### ⚙️ Settings")
    signal_limit  = st.slider("Signals to display", 10, 100, 30)
    alert_limit   = st.slider("Alerts to display",  5,  50,  15)
    
    st.markdown("---")
    if st.button("🗑 Clear Database", use_container_width=True):
        requests.delete(f"{API_BASE}/clear")
        st.success("Database cleared!")
        st.rerun()

    st.markdown("---")
    st.markdown("""
    <div style="color:#4a6fa5; font-size:0.75rem; font-family:monospace;">
    WSIS v1.0<br>
    Academic Demo System<br>
    AI-Powered Threat Detection
    </div>
    """, unsafe_allow_html=True)


# ── Main Header ───────────────────────────────────────────────────────────────

st.markdown('<div class="main-title">📡 Wireless Signal Intelligence System</div>', unsafe_allow_html=True)
st.markdown('<div class="subtitle">▸ AI-POWERED THREAT DETECTION · METADATA ANALYSIS · REAL-TIME CLASSIFICATION</div>', unsafe_allow_html=True)

# API connectivity check
try:
    health = requests.get(f"{API_BASE}/", timeout=3).json()
    st.success(f"✅ API Online — {health.get('service', '')}")
except Exception:
    st.error("❌ API Offline — Start the backend: `python scripts/run_backend.py`")
    st.stop()


# ── Scan Triggers ─────────────────────────────────────────────────────────────

if wifi_btn:
    with st.spinner("Scanning WiFi networks …"):
        res = api_post(f"/scan/wifi?use_real={str(show_real).lower()}")
    if res:
        threats = sum(1 for s in res.get("signals", []) if s.get("result") == "Threat")
        st.success(f"✅ WiFi Scan Complete — {res['count']} networks found | ⚠ {threats} threats")
        time.sleep(0.5)
        st.rerun()

if bt_btn:
    with st.spinner("Scanning Bluetooth devices …"):
        res = api_post(f"/scan/bluetooth?use_real={str(show_real).lower()}")
    if res:
        threats = sum(1 for s in res.get("signals", []) if s.get("result") == "Threat")
        st.success(f"✅ Bluetooth Scan Complete — {res['count']} devices found | ⚠ {threats} threats")
        time.sleep(0.5)
        st.rerun()


# ── Stats Row ─────────────────────────────────────────────────────────────────

stats = api_get("/stats", {})

c1, c2, c3, c4, c5 = st.columns(5)
for col, (val, label, color) in zip(
    [c1, c2, c3, c4, c5],
    [
        (stats.get("total_signals", 0),   "Total Signals",    "#00d4ff"),
        (stats.get("wifi_count", 0),       "WiFi Networks",    "#7b61ff"),
        (stats.get("bluetooth_count", 0),  "BT Devices",       "#06d6a0"),
        (stats.get("threat_count", 0),     "Threats Found",    "#ff2d55"),
        (stats.get("total_alerts", 0),     "Alerts Raised",    "#ff9500"),
    ]
):
    with col:
        st.markdown(f"""
        <div class="stat-card">
            <div class="stat-value" style="color:{color};">{val}</div>
            <div class="stat-label">{label}</div>
        </div>
        """, unsafe_allow_html=True)

st.markdown('<hr class="section-divider">', unsafe_allow_html=True)


# ── Main Content ──────────────────────────────────────────────────────────────

tab1, tab2, tab3, tab4 = st.tabs(["📋 Signal Feed", "🚨 Threat Alerts", "📊 Analytics", "ℹ️ About"])


# ── Tab 1: Signal Feed ────────────────────────────────────────────────────────

with tab1:
    st.markdown("### 📋 Detected Signals")
    
    signals_data = api_get(f"/signals?limit={signal_limit}", {})
    signals      = signals_data.get("signals", [])

    if not signals:
        st.info("No signals yet. Click **Scan WiFi** or **Scan BT** to begin.")
    else:
        # Build display DataFrame
        rows = []
        for s in signals:
            name     = s.get("ssid") or s.get("device_name") or "—"
            sig_type = s.get("type", "").upper()
            result   = s.get("result", "—")
            conf     = s.get("confidence")
            conf_str = f"{conf*100:.1f}%" if conf is not None else "—"
            rssi     = s.get("rssi", 0)
            security = s.get("security") or "—"
            ts       = s.get("timestamp", "")[:19].replace("T", " ")

            rows.append({
                "Type"       : sig_type,
                "Name/SSID"  : name,
                "MAC/BSSID"  : s.get("bssid", "—"),
                "RSSI (dBm)" : rssi,
                "Security"   : security,
                "AI Result"  : result,
                "Confidence" : conf_str,
                "Timestamp"  : ts,
            })

        df = pd.DataFrame(rows)

        # Color-code threat rows
        def highlight_threats(row):
            color = "background-color: rgba(255,45,85,0.12);" if row["AI Result"] == "Threat" else ""
            return [color] * len(row)

        styled_df = df.style.apply(highlight_threats, axis=1).map(
            lambda v: "color: #ff2d55; font-weight:700;" if v == "Threat" else
                      ("color: #00c853; font-weight:600;" if v == "Normal" else ""),
            subset=["AI Result"]
        )

        st.dataframe(styled_df, use_container_width=True, height=420)
        
        # Download
        csv = df.to_csv(index=False)
        st.download_button("⬇ Export CSV", csv, "signals_export.csv", "text/csv")


# ── Tab 2: Threat Alerts ──────────────────────────────────────────────────────

with tab2:
    st.markdown("### 🚨 Threat Alert Feed")
    
    alerts_data = api_get(f"/alerts?limit={alert_limit}", {})
    alerts      = alerts_data.get("alerts", [])

    if not alerts:
        st.success("✅ No threats detected yet.")
    else:
        for a in alerts:
            sev   = a.get("severity", "LOW")
            sev_c = {"HIGH": "#ff2d55", "MEDIUM": "#ff9500", "LOW": "#ffd60a"}.get(sev, "#aaa")
            name  = a.get("ssid") or a.get("device_name") or "Unknown"
            ts    = a.get("timestamp", "")[:19].replace("T", " ")

            with st.container():
                cols = st.columns([0.05, 0.15, 0.25, 0.25, 0.15, 0.15])
                cols[0].markdown(f"<span style='font-size:1.3rem;'>{severity_icon(sev)}</span>", unsafe_allow_html=True)
                cols[1].markdown(f"<b style='color:{sev_c};'>{sev}</b>", unsafe_allow_html=True)
                cols[2].markdown(f"**{a.get('alert_type','?')}**")
                cols[3].markdown(f"📍 `{name}` · `{a.get('bssid','?')[:17]}`")
                cols[4].markdown(f"📶 **{a.get('type','?').upper()}**")
                cols[5].markdown(f"<small style='color:#4a6fa5;'>{ts}</small>", unsafe_allow_html=True)
                st.markdown("---")


# ── Tab 3: Analytics ──────────────────────────────────────────────────────────

with tab3:
    st.markdown("### 📊 Signal Analytics")

    signals_data = api_get(f"/signals?limit=200", {})
    signals      = signals_data.get("signals", [])

    if not signals:
        st.info("Scan some signals first to see analytics.")
    else:
        df_all = pd.DataFrame(signals)

        col_a, col_b = st.columns(2)

        # ── Pie: Device type distribution ─────────────────────────────────
        with col_a:
            st.markdown("#### Device Type Distribution")
            type_counts = df_all["type"].value_counts().reset_index()
            type_counts.columns = ["Type", "Count"]
            fig_pie = px.pie(
                type_counts, names="Type", values="Count",
                color_discrete_sequence=["#7b61ff", "#00d4ff"],
                hole=0.4,
            )
            fig_pie.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor ="rgba(0,0,0,0)",
                font_color  ="#e0e6ff",
                margin=dict(t=20, b=20, l=20, r=20),
            )
            st.plotly_chart(fig_pie, use_container_width=True)

        # ── Pie: Threat vs Normal ─────────────────────────────────────────
        with col_b:
            st.markdown("#### Threat Classification Split")
            result_counts = df_all["result"].value_counts().reset_index()
            result_counts.columns = ["Result", "Count"]
            fig_res = px.pie(
                result_counts, names="Result", values="Count",
                color_discrete_map={"Normal": "#00c853", "Threat": "#ff2d55"},
                hole=0.4,
            )
            fig_res.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor ="rgba(0,0,0,0)",
                font_color  ="#e0e6ff",
                margin=dict(t=20, b=20, l=20, r=20),
            )
            st.plotly_chart(fig_res, use_container_width=True)

        # ── Line: RSSI over time ──────────────────────────────────────────
        st.markdown("#### Signal Strength (RSSI) Over Time")
        df_plot = df_all[["timestamp", "rssi", "type", "result"]].copy()
        df_plot["timestamp"] = pd.to_datetime(df_plot["timestamp"], errors="coerce")
        df_plot = df_plot.dropna(subset=["timestamp", "rssi"]).sort_values("timestamp")

        if not df_plot.empty:
            fig_line = px.scatter(
                df_plot, x="timestamp", y="rssi",
                color="result",
                symbol="type",
                color_discrete_map={"Normal": "#00d4ff", "Threat": "#ff2d55"},
                labels={"rssi": "RSSI (dBm)", "timestamp": "Time"},
                opacity=0.8,
            )
            fig_line.add_hline(
                y=-50, line_dash="dash", line_color="#ff9500",
                annotation_text="Strong signal threshold (−50 dBm)",
                annotation_font_color="#ff9500",
            )
            fig_line.add_hline(
                y=-85, line_dash="dash", line_color="#ffd60a",
                annotation_text="Weak signal threshold (−85 dBm)",
                annotation_font_color="#ffd60a",
            )
            fig_line.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor ="rgba(0,0,0,0)",
                font_color  ="#e0e6ff",
                xaxis=dict(gridcolor="#1e2d5a"),
                yaxis=dict(gridcolor="#1e2d5a"),
                legend=dict(bgcolor="rgba(0,0,0,0)"),
                margin=dict(t=20, b=40),
            )
            st.plotly_chart(fig_line, use_container_width=True)

        # ── Bar: Alert types ──────────────────────────────────────────────
        alerts_data = api_get("/alerts?limit=200", {})
        alerts      = alerts_data.get("alerts", [])
        if alerts:
            st.markdown("#### Alert Type Breakdown")
            df_alerts     = pd.DataFrame(alerts)
            alert_type_ct = df_alerts["alert_type"].value_counts().reset_index()
            alert_type_ct.columns = ["Alert Type", "Count"]
            fig_bar = px.bar(
                alert_type_ct, x="Alert Type", y="Count",
                color="Count",
                color_continuous_scale=["#7b61ff", "#ff2d55"],
            )
            fig_bar.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor ="rgba(0,0,0,0)",
                font_color  ="#e0e6ff",
                xaxis=dict(gridcolor="#1e2d5a"),
                yaxis=dict(gridcolor="#1e2d5a"),
                coloraxis_showscale=False,
                margin=dict(t=20, b=20),
            )
            st.plotly_chart(fig_bar, use_container_width=True)


# ── Tab 4: About ──────────────────────────────────────────────────────────────

with tab4:
    st.markdown("""
## 🎓 Academic Explanation

### Why Encrypted Signals Cannot Be Decoded

Modern WiFi (WPA2/WPA3) and Bluetooth (BLE) communications use strong symmetric
encryption (AES-128/AES-256). Decoding them would require:
- The session encryption key, which is negotiated privately during the handshake
- Significant computational resources (AES brute-force is computationally infeasible)
- Legal authorization — intercepting encrypted communications is illegal under
  the Computer Fraud and Abuse Act, GDPR, and equivalent laws worldwide

**This system deliberately does NOT attempt to decode communication content.**

---

### How AI Still Detects Threats Using Metadata

Even without reading message content, wireless signals expose rich metadata:

| Metadata Feature | Threat Indicator |
|---|---|
| SSID/device name | Suspicious keywords (e.g., "Evil Twin") |
| Security type | Open/WEP networks are unencrypted → easy eavesdropping |
| RSSI (signal strength) | Anomalously strong → possible rogue AP nearby |
| WiFi Channel | Non-standard channels → evasion tactic |
| Device name (BT) | Empty name → unknown/covert device |
| Scan behavior | Rapid appearance → active probing |

The **RandomForest classifier** learns patterns across these features to
distinguish normal infrastructure from threat scenarios.

---

### AI Model Architecture

```
Raw Signal
   ↓
Feature Extraction (9 features)
   ↓
RandomForestClassifier (200 trees, depth=8)
   ↓
Binary Classification: Normal | Threat
   ↓
Confidence Score [0.0 – 1.0]
   ↓
Alert Generation → Database → Dashboard
```

---

### Real-World Applications

| Domain | Use Case |
|---|---|
| 🏢 Enterprise Security | Detect rogue APs and unauthorized devices on corporate networks |
| 🏙 Smart Cities | Monitor public WiFi for anomalies and evil-twin attacks |
| 🛡 Defense | Passive RF intelligence to identify unauthorized transmitters |
| 🏥 Healthcare | Protect medical IoT devices from Bluetooth-based attacks |
| ✈️ Aviation | Detect unauthorized wireless activity in restricted areas |
| 🏫 Education | Campus network security monitoring |

---

### System Architecture

```
[WiFi Scanner (airport)]    [BT Scanner (bleak)]
          ↓                           ↓
    [Feature Engineering]   [Feature Engineering]
                    ↓
          [RandomForest AI Model]
                    ↓
          [FastAPI Backend]
                    ↓
          [SQLite Database]
                    ↓
      [Streamlit Dashboard] ← You are here
```
    """)


# ── Auto-refresh ──────────────────────────────────────────────────────────────

if auto_refresh:
    time.sleep(10)
    st.rerun()
