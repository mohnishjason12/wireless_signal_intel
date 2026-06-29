"""
scripts/run_backend.py
----------------------
Convenience launcher for the FastAPI backend.
Run from the project root:
  python scripts/run_backend.py
"""

import os
import sys
import subprocess

# Ensure project root is on the path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

# Ensure logs directory exists
os.makedirs(os.path.join(PROJECT_ROOT, "logs"), exist_ok=True)

# Ensure model is trained before starting
from model.train_model import load_model
print("[Startup] Pre-loading AI model …")
load_model()

print("[Startup] Starting FastAPI backend on http://localhost:8000")
print("[Startup] Press CTRL+C to stop\n")

subprocess.run([
    sys.executable, "-m", "uvicorn",
    "backend.api:app",
    "--host", "0.0.0.0",
    "--port", "8000",
    "--reload",
    "--log-level", "info",
], cwd=PROJECT_ROOT)
