"""
adaptive/response_engine.py — Adapt deception strategy per attacker class.

Called after classification to decide the next deception action.
"""

from adaptive.port_manager import open_bait_port
from core import logger


def react(session, classification: str, risk_score: float):
    """
    Trigger adaptive actions based on classification.

    Bot          → open a bait port to waste its time
    Brute Force  → log high-priority alert
    Manual       → open bait port + alert (human, most dangerous)
    Scanner      → open bait port immediately
    """
    ip = session.ip

    if classification == "Scanner":
        port = open_bait_port()
        if port > 0:
            logger.log_alert(ip, "MEDIUM",
                f"Scanner detected — bait port {port} opened")

    elif classification == "Bot":
        port = open_bait_port()
        if port > 0:
            logger.log_alert(ip, "MEDIUM",
                f"Bot detected — bait port {port} opened to waste resources")

    elif classification == "Brute Force":
        logger.log_alert(ip, "HIGH",
            f"Brute force attack detected — {session.login_attempts} login attempts")

    elif classification == "Manual Attacker":
        port = open_bait_port()
        logger.log_alert(ip, "CRITICAL",
            f"Human attacker detected (risk={risk_score}) — bait port {port} opened")

    print(f"[ADAPT] Reacted to {ip}: {classification} (risk={risk_score})")
