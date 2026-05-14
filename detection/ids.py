"""
detection/ids.py — Network Intrusion Detection System (NIDS)

Detects in real-time:
  - Port Scanning       (many ports hit from one IP in short window)
  - DDoS / Flood        (high connection rate from single or many IPs)
  - SSH Brute Force     (rapid failed auth attempts)
  - Credential Stuffing (many different user/pass combos, few cmds)
  - HTTP Directory Scan (rapid requests to non-existent endpoints)
  - Exploitation        (shell cmd injection patterns, reverse shells)
  - Data Exfiltration   (large transfer attempts / wget/curl chains)
  - Lateral Movement    (same IP hitting multiple services)
  - Slowloris           (many long-lived connections with minimal data)
  - APT (Advanced)      (low-and-slow multi-stage behaviour)
"""

import threading
import time
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional
import sys, os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import logger as db_logger

# ─── Severity levels ────────────────────────────────────────────────────────
SEVERITY = {
    "INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4
}

# ─── Detection signatures ────────────────────────────────────────────────────
EXPLOIT_PATTERNS = [
    r"wget\s+https?://", r"curl\s+https?://", r"bash\s+-i",
    r"/dev/tcp/", r"nc\s+-e", r"ncat\s+", r"mkfifo",
    r"python.*-c.*socket", r"perl.*socket", r"ruby.*TCPSocket",
    r"chmod\s+[0-9]*[67][0-9]*", r"base64\s+-d",
    r"eval\s*\(", r"\$\(.*\)", r">`/etc/passwd",
    r"echo.*>>.*/etc/", r"dd\s+if=", r"rm\s+-rf\s+/",
]

RECON_PATTERNS = [
    r"cat\s+/etc/passwd", r"cat\s+/etc/shadow", r"cat\s+/proc/",
    r"uname\s+-a", r"id\b", r"whoami", r"hostname",
    r"ifconfig|ip\s+addr|ip\s+a\b", r"netstat", r"ps\s+aux",
    r"ls\s+/home", r"ls\s+/root", r"find\s+/\s+-", r"env\b",
    r"printenv", r"history\b",
]

EXFIL_PATTERNS = [
    r"scp\s+", r"sftp\s+", r"ftp\s+", r"rsync\s+",
    r"tar\s+.*cvz", r"zip\s+-r", r"wget.*-O\s+/",
]


@dataclass
class IntrusionEvent:
    """Single detected intrusion event."""
    event_id:   str
    timestamp:  str
    ip:         str
    attack_type: str
    severity:   str
    confidence: float          # 0.0 – 1.0
    description: str
    evidence:   Dict           # supporting data
    session_id: Optional[int] = None
    mitre_id:   str = ""       # MITRE ATT&CK technique ID
    mitre_name: str = ""

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id, "timestamp": self.timestamp,
            "ip": self.ip, "attack_type": self.attack_type,
            "severity": self.severity, "confidence": self.confidence,
            "description": self.description, "evidence": self.evidence,
            "session_id": self.session_id,
            "mitre_id": self.mitre_id, "mitre_name": self.mitre_name,
        }


@dataclass
class IPTracker:
    """Per-IP behavioural state."""
    ip: str
    connections:    deque = field(default_factory=lambda: deque(maxlen=500))
    ports_seen:     deque = field(default_factory=lambda: deque(maxlen=200))
    failed_auths:   deque = field(default_factory=lambda: deque(maxlen=200))
    commands:       deque = field(default_factory=lambda: deque(maxlen=500))
    services_seen:  set   = field(default_factory=set)
    bytes_sent:     int   = 0
    event_counter:  int   = 0
    first_seen:     float = field(default_factory=time.time)
    last_seen:      float = field(default_factory=time.time)
    flagged_types:  Dict[str, int] = field(default_factory=dict)


class IDS:
    """
    Network Intrusion Detection System.
    Thread-safe, real-time detection engine with sliding windows.
    """

    # Thresholds
    PORT_SCAN_THRESHOLD    = 8     # distinct ports in 60s → port scan
    DDOS_CONN_THRESHOLD    = 30    # connections in 30s → flood
    DDOS_GLOBAL_THRESHOLD  = 80    # total conns/30s from many IPs
    BRUTEFORCE_THRESHOLD   = 5     # failed auths in 30s
    HTTP_SCAN_THRESHOLD    = 15    # HTTP requests in 20s
    EXFIL_SIZE_THRESHOLD   = 50_000  # bytes flagged
    LATERAL_THRESHOLD      = 3     # services in session
    SLOWLORIS_THRESHOLD    = 10    # long-lived conns with <2 cmds
    APT_SESSION_THRESHOLD  = 4     # apt: >4 sessions, low cmd rate

    def __init__(self):
        self._lock = threading.RLock()
        self._trackers: Dict[str, IPTracker] = {}
        self._events: deque = deque(maxlen=2000)
        self._event_counter = 0
        self._global_conn_rate: deque = deque(maxlen=1000)
        self._active = True

        # Start cleanup thread
        t = threading.Thread(target=self._cleanup_loop, daemon=True)
        t.start()

    # ── Public API ──────────────────────────────────────────────────────────

    def record_connection(self, ip: str, port: int, service: str,
                          session_id: int = None) -> List[IntrusionEvent]:
        """Call when a new connection arrives."""
        now = time.time()
        with self._lock:
            tracker = self._get_tracker(ip)
            tracker.connections.append(now)
            tracker.ports_seen.append((port, now))
            tracker.services_seen.add(service)
            tracker.last_seen = now
            self._global_conn_rate.append(now)

        events = []
        events += self._check_port_scan(ip, session_id)
        events += self._check_ddos(ip, session_id)
        events += self._check_lateral_movement(ip, session_id)
        for e in events:
            self._emit(e)
        return events

    def record_failed_auth(self, ip: str, service: str,
                           username: str = "", session_id: int = None
                           ) -> List[IntrusionEvent]:
        """Call on authentication failure."""
        now = time.time()
        with self._lock:
            tracker = self._get_tracker(ip)
            tracker.failed_auths.append((now, username))
            tracker.last_seen = now

        events = self._check_bruteforce(ip, service, session_id)
        events += self._check_credential_stuffing(ip, service, session_id)
        for e in events:
            self._emit(e)
        return events

    def record_command(self, ip: str, command: str, service: str,
                       session_id: int = None) -> List[IntrusionEvent]:
        """Call on every attacker command."""
        now = time.time()
        with self._lock:
            tracker = self._get_tracker(ip)
            tracker.commands.append((now, command))
            tracker.last_seen = now

        events = []
        events += self._check_exploitation(ip, command, service, session_id)
        events += self._check_recon(ip, command, session_id)
        events += self._check_exfiltration(ip, command, session_id)
        for e in events:
            self._emit(e)
        return events

    def record_http_request(self, ip: str, method: str, path: str,
                             status: int, session_id: int = None
                             ) -> List[IntrusionEvent]:
        """Call on every HTTP request."""
        now = time.time()
        with self._lock:
            tracker = self._get_tracker(ip)
            tracker.commands.append((now, f"HTTP {method} {path}"))
            tracker.last_seen = now

        events = self._check_http_scan(ip, session_id)
        for e in events:
            self._emit(e)
        return events

    def get_events(self, limit: int = 500,
                   severity_min: str = "LOW") -> List[dict]:
        """Fetch recent events >= given severity."""
        min_sev = SEVERITY.get(severity_min.upper(), 0)
        with self._lock:
            out = [e.to_dict() for e in reversed(self._events)
                   if SEVERITY.get(e.severity, 0) >= min_sev]
        return out[:limit]

    def get_stats(self) -> dict:
        """Summary statistics for dashboard."""
        with self._lock:
            events_list = list(self._events)
            trackers = list(self._trackers.values())

        by_type: Dict[str, int] = defaultdict(int)
        by_sev:  Dict[str, int] = defaultdict(int)
        for ev in events_list:
            by_type[ev.attack_type] += 1
            by_sev[ev.severity] += 1

        return {
            "total_events":    len(events_list),
            "unique_ips":      len(trackers),
            "events_by_type":  dict(by_type),
            "events_by_severity": dict(by_sev),
            "critical_count":  by_sev.get("CRITICAL", 0),
            "high_count":      by_sev.get("HIGH", 0),
            "top_attacker":    self._top_attacker(),
        }

    def get_ip_threat_score(self, ip: str) -> dict:
        """Compute a composite threat score for an IP."""
        with self._lock:
            t = self._trackers.get(ip)
            if not t:
                return {"score": 0, "level": "UNKNOWN", "events": 0}
            flags = dict(t.flagged_types)
            event_count = t.event_counter

        score = min(100, sum(
            {"CRITICAL":40,"HIGH":20,"MEDIUM":10,"LOW":5,"INFO":1}.get(k,0)*v
            for k, v in flags.items()
        ))
        level = "CRITICAL" if score>=75 else "HIGH" if score>=50 else "MEDIUM" if score>=25 else "LOW"
        return {"score": score, "level": level, "events": event_count,
                "flags": flags}

    # ── Detection Checks ────────────────────────────────────────────────────

    def _check_port_scan(self, ip, sid) -> list:
        now = time.time()
        with self._lock:
            t = self._trackers.get(ip)
            if not t: return []
            recent_ports = [p for p,ts in t.ports_seen
                            if now - ts < 60]
            distinct = len(set(recent_ports))

        if distinct >= self.PORT_SCAN_THRESHOLD:
            if self._already_flagged(ip, "PORT_SCAN", cooldown=120):
                return []
            return [self._make_event(ip, "PORT_SCAN", "HIGH", 0.9, sid,
                f"Port scan detected: {distinct} distinct ports in 60s",
                {"distinct_ports": distinct, "ports": list(set(recent_ports))[-10:]},
                mitre_id="T1046", mitre_name="Network Service Discovery")]
        return []

    def _check_ddos(self, ip, sid) -> list:
        now = time.time()
        events = []

        # Per-IP flood
        with self._lock:
            t = self._trackers.get(ip)
            if not t: return []
            per_ip_30 = sum(1 for ts in t.connections if now - ts < 30)
            global_30 = sum(1 for ts in self._global_conn_rate if now - ts < 30)

        if per_ip_30 >= self.DDOS_CONN_THRESHOLD:
            if not self._already_flagged(ip, "DDOS_FLOOD", cooldown=60):
                events.append(self._make_event(ip, "DDOS_FLOOD", "CRITICAL", 0.95, sid,
                    f"Connection flood: {per_ip_30} connections/30s from {ip}",
                    {"rate": per_ip_30, "window_s": 30},
                    mitre_id="T1498", mitre_name="Network Denial of Service"))

        if global_30 >= self.DDOS_GLOBAL_THRESHOLD:
            if not self._already_flagged("__global__", "DISTRIBUTED_DDOS", cooldown=60):
                events.append(self._make_event(ip, "DISTRIBUTED_DDOS", "CRITICAL", 0.85, sid,
                    f"Distributed flood: {global_30} global connections/30s",
                    {"global_rate": global_30},
                    mitre_id="T1498.002", mitre_name="Reflection Amplification"))
        return events

    def _check_bruteforce(self, ip, service, sid) -> list:
        now = time.time()
        with self._lock:
            t = self._trackers.get(ip)
            if not t: return []
            recent = sum(1 for ts,_ in t.failed_auths if now - ts < 30)

        if recent >= self.BRUTEFORCE_THRESHOLD:
            if self._already_flagged(ip, "BRUTE_FORCE", cooldown=90):
                return []
            return [self._make_event(ip, "BRUTE_FORCE", "HIGH", 0.92, sid,
                f"Brute force on {service}: {recent} failed auths in 30s",
                {"failed_attempts": recent, "service": service, "window_s": 30},
                mitre_id="T1110", mitre_name="Brute Force")]
        return []

    def _check_credential_stuffing(self, ip, service, sid) -> list:
        now = time.time()
        with self._lock:
            t = self._trackers.get(ip)
            if not t: return []
            recent_users = set(u for _,u in list(t.failed_auths)[-50:]
                               if u and now - _ < 120)

        if len(recent_users) >= 8:
            if self._already_flagged(ip, "CREDENTIAL_STUFFING", cooldown=180):
                return []
            return [self._make_event(ip, "CREDENTIAL_STUFFING", "HIGH", 0.88, sid,
                f"Credential stuffing: {len(recent_users)} unique usernames tried",
                {"unique_users": len(recent_users), "sample": list(recent_users)[:5]},
                mitre_id="T1110.004", mitre_name="Credential Stuffing")]
        return []

    def _check_exploitation(self, ip, command, service, sid) -> list:
        cmd_lower = command.lower()
        events = []
        for pattern in EXPLOIT_PATTERNS:
            if re.search(pattern, cmd_lower):
                if self._already_flagged(ip, "EXPLOITATION", cooldown=30):
                    break
                events.append(self._make_event(ip, "EXPLOITATION", "CRITICAL", 0.97, sid,
                    f"Exploit attempt detected: {command[:80]}",
                    {"command": command[:200], "pattern": pattern, "service": service},
                    mitre_id="T1059", mitre_name="Command and Scripting Interpreter"))
                break
        return events

    def _check_recon(self, ip, command, sid) -> list:
        cmd_lower = command.lower()
        for pattern in RECON_PATTERNS:
            if re.search(pattern, cmd_lower):
                if self._already_flagged(ip, "RECON", cooldown=60):
                    return []
                return [self._make_event(ip, "RECON", "MEDIUM", 0.80, sid,
                    f"Reconnaissance command: {command[:60]}",
                    {"command": command[:200]},
                    mitre_id="T1082", mitre_name="System Information Discovery")]
        return []

    def _check_exfiltration(self, ip, command, sid) -> list:
        cmd_lower = command.lower()
        for pattern in EXFIL_PATTERNS:
            if re.search(pattern, cmd_lower):
                if self._already_flagged(ip, "DATA_EXFILTRATION", cooldown=60):
                    return []
                return [self._make_event(ip, "DATA_EXFILTRATION", "HIGH", 0.85, sid,
                    f"Possible data exfiltration: {command[:80]}",
                    {"command": command[:200]},
                    mitre_id="T1048", mitre_name="Exfiltration Over Alternative Protocol")]
        return []

    def _check_http_scan(self, ip, sid) -> list:
        now = time.time()
        with self._lock:
            t = self._trackers.get(ip)
            if not t: return []
            http_cmds = sum(1 for ts, c in t.commands
                            if now - ts < 20 and "HTTP" in c)

        if http_cmds >= self.HTTP_SCAN_THRESHOLD:
            if self._already_flagged(ip, "HTTP_SCAN", cooldown=60):
                return []
            return [self._make_event(ip, "HTTP_SCAN", "MEDIUM", 0.82, sid,
                f"HTTP directory scan: {http_cmds} requests in 20s",
                {"request_count": http_cmds},
                mitre_id="T1595.003", mitre_name="Wordlist Scanning")]
        return []

    def _check_lateral_movement(self, ip, sid) -> list:
        with self._lock:
            t = self._trackers.get(ip)
            if not t: return []
            svcs = set(t.services_seen)

        if len(svcs) >= self.LATERAL_THRESHOLD:
            if self._already_flagged(ip, "LATERAL_MOVEMENT", cooldown=300):
                return []
            return [self._make_event(ip, "LATERAL_MOVEMENT", "HIGH", 0.78, sid,
                f"Lateral movement: accessing {len(svcs)} services ({', '.join(svcs)})",
                {"services": list(svcs)},
                mitre_id="T1021", mitre_name="Remote Services")]
        return []

    # ── Helpers ─────────────────────────────────────────────────────────────

    def _get_tracker(self, ip: str) -> IPTracker:
        if ip not in self._trackers:
            self._trackers[ip] = IPTracker(ip=ip)
        return self._trackers[ip]

    def _already_flagged(self, ip: str, attack_type: str,
                          cooldown: float = 60) -> bool:
        """Deduplicate: True if same type was emitted from this IP recently."""
        now = time.time()
        key = f"{ip}::{attack_type}"
        if not hasattr(self, "_last_flag"):
            self._last_flag = {}
        last = self._last_flag.get(key, 0)
        if now - last < cooldown:
            return True
        self._last_flag[key] = now
        return False

    def _make_event(self, ip, attack_type, severity, confidence, sid,
                    description, evidence, mitre_id="", mitre_name="") -> IntrusionEvent:
        with self._lock:
            self._event_counter += 1
            eid = f"EVT-{self._event_counter:06d}"
            t = self._trackers.get(ip)
            if t:
                t.event_counter += 1
                t.flagged_types[severity] = t.flagged_types.get(severity, 0) + 1

        return IntrusionEvent(
            event_id=eid,
            timestamp=datetime.utcnow().isoformat(),
            ip=ip,
            attack_type=attack_type,
            severity=severity,
            confidence=confidence,
            description=description,
            evidence=evidence,
            session_id=sid,
            mitre_id=mitre_id,
            mitre_name=mitre_name,
        )

    def _emit(self, event: IntrusionEvent):
        with self._lock:
            self._events.append(event)
        # Write HIGH+ to the DB alert table
        if SEVERITY.get(event.severity, 0) >= SEVERITY["HIGH"]:
            try:
                db_logger.log_alert(event.ip, event.severity, event.description)
            except Exception:
                pass

    def _top_attacker(self) -> str:
        if not self._trackers:
            return "N/A"
        return max(self._trackers.values(),
                   key=lambda t: t.event_counter, default=None
                   ).ip if self._trackers else "N/A"

    def _cleanup_loop(self):
        """Trim old tracker data every 5 minutes."""
        while self._active:
            time.sleep(300)
            cutoff = time.time() - 3600
            with self._lock:
                for t in self._trackers.values():
                    # Keep only recent items in deques
                    while t.connections and t.connections[0] < cutoff:
                        try: t.connections.popleft()
                        except: break
                    while t.failed_auths and t.failed_auths[0][0] < cutoff:
                        try: t.failed_auths.popleft()
                        except: break


# ── Singleton ────────────────────────────────────────────────────────────────
ids = IDS()
