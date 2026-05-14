"""
ai/feature_extractor.py — Extract behavioral features from a live Session.

7 features for the Random Forest classifier:
  1. cmd_count         — total commands sent
  2. unique_cmd_ratio  — unique commands / total (diversity)
  3. has_download      — wget or curl detected  (0/1)
  4. avg_delay         — avg seconds between commands
  5. session_duration  — total session length (seconds)
  6. login_attempts    — failed logins before shell
  7. has_recon         — uname/id/ifconfig detected (0/1)
"""

from core.session import Session
import numpy as np


def extract(session: Session) -> np.ndarray:
    cmds = session.commands
    n = len(cmds)
    unique_ratio = len(set(cmds)) / n if n > 0 else 0.0

    return np.array([
        float(n),
        float(unique_ratio),
        float(1 if session.has_download() else 0),
        float(session.avg_delay()),
        float(session.duration()),
        float(session.login_attempts),
        float(1 if session.has_recon() else 0),
    ]).reshape(1, -1)


FEATURE_NAMES = [
    "cmd_count",
    "unique_cmd_ratio",
    "has_download",
    "avg_delay",
    "session_duration",
    "login_attempts",
    "has_recon",
]
