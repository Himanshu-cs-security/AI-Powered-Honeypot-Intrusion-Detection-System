"""
ai/classifier.py — Runtime classifier using trained Random Forest model.

classify_session(session) → (label: str, risk_score: float 0-100)

If model.pkl doesn't exist, trains it automatically on first call.
"""

import os
import threading
import joblib
import numpy as np

from ai.feature_extractor import extract

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")
CLASSES = ["Bot", "Brute Force", "Manual Attacker", "Scanner"]

_model = None
_model_lock = threading.Lock()


def _load_model():
    global _model
    with _model_lock:
        if _model is None:
            if not os.path.exists(MODEL_PATH):
                print("[AI] No model found — training now...")
                from ai.train import train_model
                _model = train_model()
            else:
                _model = joblib.load(MODEL_PATH)
                print("[AI] Model loaded from disk.")
    return _model


def classify_session(session) -> tuple:
    """
    Returns (class_label: str, risk_score: float 0-100).

    Risk score formula:
      - Base from predicted class (Bot=60, BruteForce=70, Manual=85, Scanner=40)
      - +15 if has_download
      - +10 if has_recon
      - +5 per 10 login_attempts beyond 5
      - Capped at 100
    """
    model = _load_model()
    features = extract(session)

    try:
        pred = model.predict(features)[0]
        proba = model.predict_proba(features)[0]
        label = CLASSES[pred]
        confidence = float(proba[pred])
    except Exception:
        label = "Unknown"
        confidence = 0.0
        pred = -1

    # Risk score calculation
    base_scores = {
        "Bot": 60, "Brute Force": 75,
        "Manual Attacker": 85, "Scanner": 40, "Unknown": 30
    }
    risk = float(base_scores.get(label, 30))
    if session.has_download():
        risk += 15
    if session.has_recon():
        risk += 10
    extra_logins = max(0, session.login_attempts - 5)
    risk += (extra_logins // 10) * 5
    risk = min(risk, 100.0)

    return label, round(risk, 1)


def retrain_with_real_data(sessions_data: list):
    """
    sessions_data: list of (features_array, label_int)
    Merges with synthetic data and retrains.
    """
    from ai.train import generate_synthetic_data, train_model, MODEL_PATH
    import numpy as np

    if not sessions_data:
        return

    X_real = np.array([s[0] for s in sessions_data])
    y_real = np.array([s[1] for s in sessions_data])
    X_syn, y_syn = generate_synthetic_data(n_per_class=200)

    X_all = np.vstack([X_syn, X_real])
    y_all = np.concatenate([y_syn, y_real])

    from sklearn.ensemble import RandomForestClassifier
    clf = RandomForestClassifier(n_estimators=150, max_depth=10, random_state=42)
    clf.fit(X_all, y_all)
    joblib.dump(clf, MODEL_PATH)

    global _model
    with _model_lock:
        _model = clf
    print(f"[AI] Model retrained with {len(sessions_data)} real sessions.")
