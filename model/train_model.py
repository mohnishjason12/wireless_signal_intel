"""
model/train_model.py
--------------------
AI / ML Model — Training & Inference

Model: RandomForestClassifier (scikit-learn)
Task : Binary classification → 'Normal' | 'Threat'

The model is trained on a hand-crafted labeled dataset that covers:
  - Normal WiFi (strong signal, known security, named SSID)
  - Normal Bluetooth (known devices, reasonable RSSI)
  - Threat WiFi (open security, suspicious keywords, evil-twin patterns)
  - Threat Bluetooth (unnamed devices, suspiciously close beacons)

The trained model is saved to model/rf_model.pkl and loaded at
runtime by the FastAPI backend.
"""

import os
import pickle
import numpy as np
from datetime import datetime

# ── Paths ─────────────────────────────────────────────────────────────────────
MODEL_DIR  = os.path.dirname(__file__)
MODEL_PATH = os.path.join(MODEL_DIR, "rf_model.pkl")

# ── Training Dataset ──────────────────────────────────────────────────────────
# Each row: [rssi_norm, is_wifi, is_bt, is_open, no_name, unusual_ch,
#            very_strong, very_weak, suspicious_kw]
# Label: 0 = Normal, 1 = Threat

TRAINING_DATA = [
    # ── Normal WiFi ──────────────────────────────────────────────────────────
    ([0.7, 1, 0, 0, 0, 0, 0, 0, 0], 0),  # WPA2, good signal, named
    ([0.6, 1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.8, 1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.5, 1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.65,1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.55,1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.75,1, 0, 0, 0, 0, 1, 0, 0], 0),  # slightly strong but named
    ([0.4, 1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.45,1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.72,1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.68,1, 0, 0, 0, 0, 0, 0, 0], 0),
    ([0.58,1, 0, 0, 0, 0, 0, 0, 0], 0),

    # ── Normal Bluetooth ─────────────────────────────────────────────────────
    ([0.6, 0, 1, 0, 0, 0, 0, 0, 0], 0),  # known device, normal RSSI
    ([0.5, 0, 1, 0, 0, 0, 0, 0, 0], 0),
    ([0.55,0, 1, 0, 0, 0, 0, 0, 0], 0),
    ([0.45,0, 1, 0, 0, 0, 0, 0, 0], 0),
    ([0.65,0, 1, 0, 0, 0, 0, 0, 0], 0),
    ([0.7, 0, 1, 0, 0, 0, 0, 0, 0], 0),
    ([0.4, 0, 1, 0, 0, 0, 0, 0, 0], 0),
    ([0.48,0, 1, 0, 0, 0, 0, 0, 0], 0),

    # ── Threat WiFi ──────────────────────────────────────────────────────────
    ([0.7, 1, 0, 1, 0, 0, 0, 0, 0], 1),  # Open network
    ([0.6, 1, 0, 1, 0, 0, 0, 0, 0], 1),
    ([0.5, 1, 0, 1, 0, 0, 0, 0, 0], 1),
    ([0.65,1, 0, 1, 0, 0, 0, 0, 0], 1),
    ([0.7, 1, 0, 0, 1, 0, 0, 0, 0], 1),  # Unnamed SSID
    ([0.6, 1, 0, 0, 1, 0, 0, 0, 0], 1),
    ([0.5, 1, 0, 0, 0, 1, 0, 0, 0], 1),  # Unusual channel
    ([0.55,1, 0, 0, 0, 1, 0, 0, 0], 1),
    ([0.9, 1, 0, 0, 0, 0, 1, 0, 0], 1),  # Suspiciously strong signal
    ([0.85,1, 0, 0, 0, 0, 1, 0, 0], 1),
    ([0.3, 1, 0, 0, 0, 0, 0, 1, 0], 1),  # Very weak (rogue at edge)
    ([0.25,1, 0, 0, 0, 0, 0, 1, 0], 1),
    ([0.7, 1, 0, 0, 0, 0, 0, 0, 1], 1),  # Suspicious keyword
    ([0.6, 1, 0, 0, 0, 0, 0, 0, 1], 1),
    ([0.8, 1, 0, 1, 0, 0, 1, 0, 1], 1),  # Combined threats
    ([0.7, 1, 0, 1, 1, 0, 0, 0, 1], 1),
    ([0.6, 1, 0, 1, 0, 1, 0, 0, 0], 1),
    ([0.5, 1, 0, 0, 1, 1, 0, 0, 0], 1),
    ([0.55,1, 0, 1, 1, 0, 0, 0, 1], 1),

    # ── Threat Bluetooth ─────────────────────────────────────────────────────
    ([0.6, 0, 1, 0, 1, 0, 0, 0, 0], 1),  # No device name
    ([0.5, 0, 1, 0, 1, 0, 0, 0, 0], 1),
    ([0.7, 0, 1, 0, 1, 0, 0, 0, 0], 1),
    ([0.9, 0, 1, 0, 0, 0, 1, 0, 0], 1),  # Suspiciously strong BT
    ([0.85,0, 1, 0, 0, 0, 1, 0, 0], 1),
    ([0.6, 0, 1, 0, 0, 0, 0, 0, 1], 1),  # Suspicious keyword
    ([0.55,0, 1, 0, 1, 0, 0, 0, 1], 1),  # No name + keyword
    ([0.7, 0, 1, 0, 1, 0, 1, 0, 1], 1),  # Combined threats
]


def generate_noisy_samples(base_data, n_augment=5, noise_std=0.05):
    """
    Augment training data by adding Gaussian noise to continuous features.
    Only the rssi_normalized column (index 0) is continuous.
    """
    augmented_X, augmented_y = [], []
    for features, label in base_data:
        for _ in range(n_augment):
            noisy = features.copy()
            noisy[0] = float(np.clip(noisy[0] + np.random.normal(0, noise_std), 0, 1))
            augmented_X.append(noisy)
            augmented_y.append(label)
    return augmented_X, augmented_y


def train_and_save():
    """Train the RandomForest model and save it to disk."""
    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import cross_val_score
    except ImportError:
        print("[Model] scikit-learn not installed. Run: pip install scikit-learn")
        return

    print("[Model] Preparing training data …")
    base_X = [row[0] for row in TRAINING_DATA]
    base_y = [row[1] for row in TRAINING_DATA]

    # Augment with noise for better generalization
    aug_X, aug_y = generate_noisy_samples(TRAINING_DATA, n_augment=8)
    X = np.array(base_X + aug_X)
    y = np.array(base_y + aug_y)

    print(f"[Model] Training samples: {len(X)}  (Normal: {sum(y==0)}, Threat: {sum(y==1)})")

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        min_samples_leaf=2,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X, y)

    # Cross-validation accuracy
    scores = cross_val_score(clf, X, y, cv=5, scoring="accuracy")
    print(f"[Model] CV Accuracy: {scores.mean():.3f} ± {scores.std():.3f}")

    # Save model
    os.makedirs(MODEL_DIR, exist_ok=True)
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(clf, f)

    print(f"[Model] Saved to {MODEL_PATH}")
    return clf


# ── Inference ─────────────────────────────────────────────────────────────────

_model_cache = None


def load_model():
    """Load the trained model from disk (cached in memory)."""
    global _model_cache
    if _model_cache is None:
        if not os.path.exists(MODEL_PATH):
            print("[Model] Model file not found. Training now …")
            _model_cache = train_and_save()
        else:
            with open(MODEL_PATH, "rb") as f:
                _model_cache = pickle.load(f)
            print(f"[Model] Loaded from {MODEL_PATH}")
    return _model_cache


def predict(feature_vector: list[float]) -> dict:
    """
    Run inference on a single feature vector.
    
    Returns
    -------
    dict with keys:
      - result      : 'Normal' or 'Threat'
      - confidence  : float [0, 1]
      - label       : int 0 or 1
    """
    clf = load_model()
    X   = np.array(feature_vector).reshape(1, -1)
    
    label      = int(clf.predict(X)[0])
    proba      = clf.predict_proba(X)[0]
    confidence = float(proba[label])
    result     = "Threat" if label == 1 else "Normal"

    return {
        "result"    : result,
        "confidence": round(confidence, 4),
        "label"     : label,
    }


if __name__ == "__main__":
    train_and_save()
