"""
core/session.py — Per-IP session state manager.
Thread-safe dictionary tracking live attacker sessions.
"""

import threading
import time
from dataclasses import dataclass, field
from typing import List, Dict, Optional


@dataclass
class Session:
    ip: str
    port: int
    service: str
    session_id: int
    started_at: float = field(default_factory=time.time)
    commands: List[str] = field(default_factory=list)
    command_timestamps: List[float] = field(default_factory=list)
    login_attempts: int = 0
    classification: str = "Unknown"
    risk_score: float = 0.0
    country: str = ""
    city: str = ""
    lat: float = 0.0
    lon: float = 0.0

    def add_command(self, cmd: str):
        self.commands.append(cmd)
        self.command_timestamps.append(time.time())

    def duration(self) -> float:
        return time.time() - self.started_at

    def avg_delay(self) -> float:
        if len(self.command_timestamps) < 2:
            return 0.0
        delays = [
            self.command_timestamps[i] - self.command_timestamps[i - 1]
            for i in range(1, len(self.command_timestamps))
        ]
        return sum(delays) / len(delays)

    def has_recon(self) -> bool:
        recon_cmds = {"uname", "id", "ifconfig", "whoami", "hostname", "ip", "netstat", "ss"}
        return any(c.split()[0] in recon_cmds for c in self.commands if c.strip())

    def has_download(self) -> bool:
        return any("wget" in c or "curl" in c for c in self.commands)


class SessionManager:
    def __init__(self):
        self._sessions: Dict[str, Session] = {}
        self._lock = threading.Lock()

    def add(self, session: Session):
        with self._lock:
            self._sessions[session.ip] = session

    def get(self, ip: str) -> Optional[Session]:
        with self._lock:
            return self._sessions.get(ip)

    def remove(self, ip: str):
        with self._lock:
            self._sessions.pop(ip, None)

    def all(self) -> List[Session]:
        with self._lock:
            return list(self._sessions.values())

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)


# Global session manager instance
session_manager = SessionManager()
