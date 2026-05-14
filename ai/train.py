"""
ai/train.py — Train the Random Forest classifier with synthetic seed data.

Generates realistic synthetic sessions for 4 attacker classes:
  0 → Bot           (fast, many login attempts, few unique commands)
  1 → Brute Force   (many login attempts, minimal commands)
  2 → Manual        (slow, diverse commands, recon + download)
  3 → Scanner       (no shell, zero commands, many login fails)

Run independently: python -m ai.train
Or called automatically by classifier.py on first use.
"""

import os
import random
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

CLASSES = ["Bot", "Brute Force", "Manual Attacker", "Scanner"]

# ── Synthetic data generators ──────────────────────────────────────────────────

def _bot_sample():
    # Fast, repetitive, many login fails, few commands
    return [
        random.randint(20, 80),   # cmd_count
        random.uniform(0.05, 0.2),# unique_cmd_ratio (low diversity)
        random.choice([0, 1]),    # has_download
        random.uniform(0.05, 0.5),# avg_delay (very fast)
        random.uniform(5, 60),    # session_duration
        random.randint(5, 30),    # login_attempts
        0,                        # has_recon
    ]

def _bruteforce_sample():
    # Many logins, almost no shell commands
    return [
        random.randint(0, 5),     # cmd_count
        random.uniform(0.8, 1.0), # unique_cmd_ratio
        0,                        # has_download
        random.uniform(0.1, 1.0), # avg_delay
        random.uniform(10, 300),  # session_duration
        random.randint(15, 100),  # login_attempts
        0,                        # has_recon
    ]

def _manual_sample():
    # Slow, diverse commands, recon, download
    return [
        random.randint(5, 30),    # cmd_count
        random.uniform(0.6, 1.0), # unique_cmd_ratio (high diversity)
        random.choice([0, 1]),    # has_download
        random.uniform(2.0, 15.0),# avg_delay (slow, thinking)
        random.uniform(60, 900),  # session_duration
        random.randint(1, 5),     # login_attempts
        random.choice([0, 1]),    # has_recon
    ]

def _scanner_sample():
    # Port scan — barely any commands, quick in/out
    return [
        random.randint(0, 2),     # cmd_count
        random.uniform(0.0, 0.5), # unique_cmd_ratio
        0,                        # has_download
        0.0,                      # avg_delay
        random.uniform(0.5, 5.0), # session_duration
        random.randint(1, 3),     # login_attempts
        0,                        # has_recon
    ]


_GENERATORS = [_bot_sample, _bruteforce_sample, _manual_sample, _scanner_sample]


def generate_synthetic_data(n_per_class: int = 300):
    X, y = [], []
    for label, gen in enumerate(_GENERATORS):
        for _ in range(n_per_class):
            X.append(gen())
            y.append(label)
    return np.array(X), np.array(y)


def train_model(n_per_class: int = 300) -> RandomForestClassifier:
    X, y = generate_synthetic_data(n_per_class)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=10,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    acc = clf.score(X_test, y_test)
    print(f"[AI] Model trained — accuracy: {acc:.2%}")
    print(classification_report(y_test, clf.predict(X_test), target_names=CLASSES))

    joblib.dump(clf, MODEL_PATH)
    print(f"[AI] Model saved → {MODEL_PATH}")
    return clf


if __name__ == "__main__":
    train_model()
