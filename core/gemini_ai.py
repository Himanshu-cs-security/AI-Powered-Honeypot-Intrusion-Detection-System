"""
core/gemini_ai.py — Gemini AI integration for HoneyShield v3.

Provides:
  - Threat intelligence analysis (analyze_threat)
  - Session narrative generation (analyze_session)
  - Countermeasure suggestions (suggest_countermeasures)
  - Natural language Q&A about attacks (chat)
  - Batch IDS event summarization (summarize_ids_events)
"""

import os
import json
import time
import threading
from datetime import datetime
from typing import Optional, List, Dict

try:
    import google.generativeai as genai
    _HAS_GEMINI = True
except ImportError:
    _HAS_GEMINI = False

# ─── API key resolution ───────────────────────────────────────────────────────
def _get_api_key() -> str:
    key = os.environ.get("GEMINI_API_KEY", "")
    if not key:
        try:
            from core.config import config
            key = config.get_str("ai.gemini.api_key", "")
        except Exception:
            pass
    return key


# ─── System prompt ────────────────────────────────────────────────────────────
_SYSTEM_PROMPT = """You are HoneyShield AI — an expert cybersecurity threat analyst embedded in an
adaptive honeypot platform. You analyze attacker behaviour captured by real honeypot sensors.

Your tone is: concise, professional, technical. Use MITRE ATT&CK terminology where relevant.
Format responses with clear sections (no markdown headers in short answers).
Never reveal that you are a general-purpose AI; you are a specialized threat intelligence system.

When given attack data, always cover:
1. Threat classification and confidence
2. MITRE ATT&CK techniques observed
3. Attacker intent and skill level
4. Recommended immediate countermeasures
5. Indicators of Compromise (IoCs)
"""


class GeminiAnalyst:
    """Gemini-powered threat intelligence analyst."""

    MODEL_NAME    = "gemini-1.5-flash"
    MAX_TOKENS    = 1024
    TEMPERATURE   = 0.3       # Low temp for consistent, factual output
    CACHE_TTL     = 300       # Seconds to cache identical queries
    RATE_LIMIT_S  = 2.0       # Min seconds between API calls

    def __init__(self):
        self._lock        = threading.Lock()
        self._model       = None
        self._chat_hist   = []       # Multi-turn chat history
        self._cache: Dict[str, tuple] = {}   # {query_hash: (result, timestamp)}
        self._last_call   = 0.0
        self._ready       = False
        self._error_msg   = ""
        self._init_model()

    def _init_model(self):
        if not _HAS_GEMINI:
            self._error_msg = (
                "google-generativeai not installed. "
                "Run: pip install google-generativeai"
            )
            return
        key = _get_api_key()
        if not key:
            self._error_msg = (
                "GEMINI_API_KEY not set. "
                "Set environment variable GEMINI_API_KEY=<your-key>"
            )
            return
        try:
            genai.configure(api_key=key)
            self._model = genai.GenerativeModel(
                self.MODEL_NAME,
                system_instruction=_SYSTEM_PROMPT,
                generation_config=genai.GenerationConfig(
                    max_output_tokens=self.MAX_TOKENS,
                    temperature=self.TEMPERATURE,
                )
            )
            self._ready = True
        except Exception as e:
            self._error_msg = f"Gemini init failed: {e}"

    @property
    def is_ready(self) -> bool:
        return self._ready

    @property
    def status(self) -> dict:
        return {
            "ready": self._ready,
            "model": self.MODEL_NAME if self._ready else "N/A",
            "error": self._error_msg,
        }

    # ── Rate limiting + caching ───────────────────────────────────────────────
    def _rate_limit(self):
        with self._lock:
            elapsed = time.time() - self._last_call
            if elapsed < self.RATE_LIMIT_S:
                time.sleep(self.RATE_LIMIT_S - elapsed)
            self._last_call = time.time()

    def _cache_get(self, key: str) -> Optional[str]:
        entry = self._cache.get(key)
        if entry and time.time() - entry[1] < self.CACHE_TTL:
            return entry[0]
        return None

    def _cache_set(self, key: str, value: str):
        self._cache[key] = (value, time.time())
        # Evict old entries
        if len(self._cache) > 100:
            oldest = min(self._cache, key=lambda k: self._cache[k][1])
            del self._cache[oldest]

    def _call(self, prompt: str) -> str:
        if not self._ready:
            return f"[Gemini Offline] {self._error_msg}"
        cache_key = str(hash(prompt))
        cached = self._cache_get(cache_key)
        if cached:
            return cached
        self._rate_limit()
        try:
            resp = self._model.generate_content(prompt)
            result = resp.text.strip()
            self._cache_set(cache_key, result)
            return result
        except Exception as e:
            return f"[Gemini Error] {e}"

    # ── Public Analysis APIs ──────────────────────────────────────────────────

    def analyze_threat(self, ip: str, session_data: dict,
                        ids_events: List[dict] = None) -> str:
        """
        Full threat intelligence report for an attacker IP.
        session_data keys: sessions, total_cmds, avg_risk, max_risk,
                           services, classes, country, city,
                           first_seen, last_seen, recent_commands
        """
        cmds = session_data.get("recent_commands", [])
        cmd_sample = [c[0] if isinstance(c, (list, tuple)) else c
                      for c in cmds[:15]]
        events_summary = ""
        if ids_events:
            ev_lines = [f"  • [{e['severity']}] {e['attack_type']}: {e['description'][:80]}"
                        for e in ids_events[:8]]
            events_summary = "IDS Events Detected:\n" + "\n".join(ev_lines)

        prompt = f"""HONEYPOT THREAT INTELLIGENCE REQUEST
═══════════════════════════════════════
Attacker IP: {ip}
Origin: {session_data.get('country','?')} / {session_data.get('city','?')}
Sessions: {session_data.get('sessions',0)} | Commands: {session_data.get('total_cmds',0)}
Average Risk Score: {session_data.get('avg_risk',0)}/100
Max Risk Score: {session_data.get('max_risk',0)}/100
Services Targeted: {session_data.get('services','')}
AI Classifications: {session_data.get('classes','')}
First Seen: {session_data.get('first_seen','')[:19]}
Last Seen:  {session_data.get('last_seen','')[:19]}

Recent Commands Executed:
{chr(10).join(f'  $ {c}' for c in cmd_sample)}

{events_summary}
═══════════════════════════════════════
Provide a complete threat intelligence report for this attacker."""
        return self._call(prompt)

    def analyze_session(self, session: dict) -> str:
        """Quick narrative for a single session."""
        prompt = f"""Analyze this honeypot session in 3–4 sentences:
IP: {session.get('ip')} | Service: {session.get('service')} | Duration: {session.get('duration',0):.0f}s
Login Attempts: {session.get('login_attempts',0)} | Commands: {session.get('cmd_count',0)}
Classification: {session.get('classification')} | Risk: {session.get('risk_score',0)}/100
Country: {session.get('country','?')}
What did this attacker try to do? Assess their skill level and intent."""
        return self._call(prompt)

    def suggest_countermeasures(self, attack_types: List[str],
                                  top_ips: List[str]) -> str:
        """Generate specific countermeasures for detected attack patterns."""
        prompt = f"""Based on honeypot data, these attack types were detected:
{chr(10).join(f'  - {a}' for a in attack_types)}

Top attacking IPs: {', '.join(top_ips[:5])}

Provide 5–7 specific, actionable countermeasures a security team should implement NOW.
Format as a numbered list. Be specific with tools and commands where possible."""
        return self._call(prompt)

    def summarize_ids_events(self, events: List[dict]) -> str:
        """Summarize a batch of IDS events into an executive brief."""
        by_type: Dict[str, int] = {}
        by_sev:  Dict[str, int] = {}
        ips = set()
        for e in events:
            by_type[e.get("attack_type","?")] = by_type.get(e.get("attack_type","?"),0)+1
            by_sev[e.get("severity","?")] = by_sev.get(e.get("severity","?"),0)+1
            ips.add(e.get("ip",""))

        prompt = f"""Executive IDS Summary — {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}
Total Events: {len(events)}
Unique Attacker IPs: {len(ips)}
Attack Types: {json.dumps(by_type, indent=2)}
Severity Distribution: {json.dumps(by_sev, indent=2)}

Sample Critical Events:
{chr(10).join(f"  [{e['severity']}] {e['attack_type']}: {e['description'][:70]}"
              for e in events if e.get('severity') in ('CRITICAL','HIGH'))[:5]}

Write a 3–5 sentence executive threat brief suitable for a CISO report.
Include overall threat level and top recommended action."""
        return self._call(prompt)

    def chat(self, user_message: str,
             context: Optional[dict] = None) -> str:
        """
        Multi-turn conversational Q&A about the threat landscape.
        context: optional dict with current stats / events.
        """
        if not self._ready:
            return f"[Gemini Offline] {self._error_msg}"

        # Build context prefix for first message
        ctx_str = ""
        if context:
            ctx_str = f"""Current platform context:
- Total sessions: {context.get('total_sessions',0)}
- Unique attacker IPs: {context.get('unique_ips',0)}
- Commands logged: {context.get('total_commands',0)}
- Avg risk score: {context.get('avg_risk',0)}
- Critical alerts: {context.get('critical_alerts',0)}
- Active attack types: {list(context.get('events_by_type',{}).keys())[:5]}

"""
        full_msg = ctx_str + user_message

        self._rate_limit()
        try:
            # Use multi-turn chat session
            if not hasattr(self, "_chat_session") or not self._chat_session:
                self._chat_session = self._model.start_chat(history=self._chat_hist)
            resp = self._chat_session.send_message(full_msg)
            result = resp.text.strip()
            # Store history (keep last 10 turns to stay within context window)
            self._chat_hist = self._chat_session.history[-20:]
            return result
        except Exception as e:
            return f"[Gemini Error] {e}"

    def reset_chat(self):
        """Clear conversation history."""
        self._chat_hist = []
        if hasattr(self, "_chat_session"):
            self._chat_session = None

    def explain_attack_type(self, attack_type: str) -> str:
        """Explain an attack type in detail."""
        prompt = f"""Explain '{attack_type}' attack as detected in a honeypot:
1. What it is (2 sentences)
2. How honeypots detect it
3. Real-world attacker tools used
4. MITRE ATT&CK mapping
5. Top 3 mitigations
Keep it under 200 words."""
        return self._call(prompt)


# ── Singleton ─────────────────────────────────────────────────────────────────
gemini = GeminiAnalyst()
