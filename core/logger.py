"""
core/logger.py — Professional-grade logging system for AH-AIDD.

Features:
- Structured JSON logging
- Multiple output targets (file, console)
- Log rotation
- Database connection pooling
- Configurable retention policies
"""

import logging
import logging.handlers
import json
import os
import threading
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from pathlib import Path

try:
    from .config import config
except ImportError:
    # Fallback for testing
    class FallbackConfig:
        def get_str(self, key, default=""): return default
        def get_int(self, key, default=0): return default
        def get_bool(self, key, default=False): return default
    config = FallbackConfig()

# Database imports
if config.get_str('database.type', 'sqlite') == 'postgresql':
    import psycopg2
    from psycopg2.pool import SimpleConnectionPool
else:
    import sqlite3


class StructuredFormatter(logging.Formatter):
    """JSON formatter for structured logging."""

    def format(self, record):
        log_entry = {
            'timestamp': datetime.fromtimestamp(record.created).isoformat(),
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
            'module': record.module,
            'function': record.funcName,
            'line': record.lineno
        }

        # Add extra fields if present
        if hasattr(record, 'extra_data'):
            log_entry.update(record.extra_data)

        return json.dumps(log_entry)


def setup_logging():
    """Initialize the logging system."""
    logger = logging.getLogger('aidd')
    logger.setLevel(getattr(logging, config.get_str('logging.level', 'INFO').upper()))

    # Clear existing handlers
    logger.handlers.clear()

    # Console handler
    if config.get_bool('logging.console.enabled', True):
        console_handler = logging.StreamHandler()
        if config.get_str('logging.format', 'json') == 'json':
            console_handler.setFormatter(StructuredFormatter())
        else:
            console_handler.setFormatter(logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            ))
        logger.addHandler(console_handler)

    # File handler with rotation
    if config.get_bool('logging.file.enabled', True):
        log_dir = Path(config.get_str('logging.file.path', 'logs/honeypot.log')).parent
        log_dir.mkdir(exist_ok=True)

        file_handler = logging.handlers.RotatingFileHandler(
            config.get_str('logging.file.path', 'logs/honeypot.log'),
            maxBytes=config.get_int('logging.file.max_size_mb', 100) * 1024 * 1024,
            backupCount=config.get_int('logging.file.backup_count', 5)
        )
        if config.get_str('logging.format', 'json') == 'json':
            file_handler.setFormatter(StructuredFormatter())
        else:
            file_handler.setFormatter(logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            ))
        logger.addHandler(file_handler)

    return logger


# Global logger instance
logger = setup_logging()

# Database connection management
_db_pool = None
_db_lock = threading.Lock()


def _get_db_connection():
    """Get database connection with pooling support."""
    global _db_pool

    with _db_lock:
        if _db_pool is None:
            db_type = config.get_str('database.type', 'sqlite')

            if db_type == 'postgresql':
                _db_pool = SimpleConnectionPool(
                    minconn=1,
                    maxconn=20,
                    host=config.get_str('database.postgresql.host', 'localhost'),
                    port=config.get_int('database.postgresql.port', 5432),
                    database=config.get_str('database.postgresql.database', 'honeypot'),
                    user=config.get_str('database.postgresql.user', ''),
                    password=config.get_str('database.postgresql.password', ''),
                    sslmode=config.get_str('database.postgresql.ssl_mode', 'require')
                )
            else:
                # SQLite - create connection pool simulation
                db_path = Path(__file__).parent.parent / config.get_str('database.sqlite.path', 'data/honeypot.db')
                db_path.parent.mkdir(exist_ok=True)
                _db_pool = db_path

        if isinstance(_db_pool, Path):
            # SQLite connection
            return sqlite3.connect(str(_db_pool), check_same_thread=False)
        else:
            # PostgreSQL connection
            return _db_pool.getconn()


def _release_db_connection(conn):
    """Release database connection back to pool."""
    if hasattr(_db_pool, 'putconn'):
        _db_pool.putconn(conn)
    else:
        conn.close()


def init_db():
    """Initialize database schema."""
    conn = _get_db_connection()
    try:
        cur = conn.cursor()

        if config.get_str('database.type', 'sqlite') == 'postgresql':
            # PostgreSQL schema
            cur.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    id          SERIAL PRIMARY KEY,
                    ip          TEXT NOT NULL,
                    port        INTEGER NOT NULL,
                    service     TEXT NOT NULL,
                    started_at  TIMESTAMP NOT NULL,
                    ended_at    TIMESTAMP,
                    duration    REAL,
                    login_attempts INTEGER DEFAULT 0,
                    cmd_count   INTEGER DEFAULT 0,
                    classification TEXT DEFAULT 'Unknown',
                    risk_score  REAL DEFAULT 0.0,
                    country     TEXT DEFAULT '',
                    city        TEXT DEFAULT '',
                    lat         REAL DEFAULT 0.0,
                    lon         REAL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS commands (
                    id          SERIAL PRIMARY KEY,
                    session_id  INTEGER NOT NULL REFERENCES sessions(id),
                    ip          TEXT NOT NULL,
                    timestamp   TIMESTAMP NOT NULL,
                    command     TEXT NOT NULL,
                    service     TEXT NOT NULL,
                    output      TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(ip);
                CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at);
                CREATE INDEX IF NOT EXISTS idx_commands_session_id ON commands(session_id);
                CREATE INDEX IF NOT EXISTS idx_commands_timestamp ON commands(timestamp);
            """)
        else:
            # SQLite schema
            cur.executescript("""
                CREATE TABLE IF NOT EXISTS sessions (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip          TEXT NOT NULL,
                    port        INTEGER NOT NULL,
                    service     TEXT NOT NULL,
                    started_at  TEXT NOT NULL,
                    ended_at    TEXT,
                    duration    REAL,
                    login_attempts INTEGER DEFAULT 0,
                    cmd_count   INTEGER DEFAULT 0,
                    classification TEXT DEFAULT 'Unknown',
                    risk_score  REAL DEFAULT 0.0,
                    country     TEXT DEFAULT '',
                    city        TEXT DEFAULT '',
                    lat         REAL DEFAULT 0.0,
                    lon         REAL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS commands (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id  INTEGER NOT NULL,
                    ip          TEXT NOT NULL,
                    timestamp   TEXT NOT NULL,
                    command     TEXT NOT NULL,
                    service     TEXT NOT NULL,
                    output      TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(ip);
                CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at);
                CREATE INDEX IF NOT EXISTS idx_commands_session_id ON commands(session_id);
                CREATE INDEX IF NOT EXISTS idx_commands_timestamp ON commands(timestamp);
            """)

        conn.commit()
        logger.info("Database initialized successfully", extra={
            'extra_data': {'db_type': config.get_str('database.type', 'sqlite')}
        })

    except Exception as e:
        logger.error(f"Database initialization failed: {e}", extra={
            'extra_data': {'error': str(e)}
        })
        raise
    finally:
        _release_db_connection(conn)


def log_session(session_data: Dict[str, Any]) -> int:
    """Log a new session to database."""
    conn = _get_db_connection()
    try:
        cur = conn.cursor()

        if config.get_str('database.type', 'sqlite') == 'postgresql':
            cur.execute("""
                INSERT INTO sessions (ip, port, service, started_at, login_attempts,
                                    cmd_count, classification, risk_score, country, city, lat, lon)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (
                session_data['ip'], session_data['port'], session_data['service'],
                session_data['started_at'], session_data.get('login_attempts', 0),
                session_data.get('cmd_count', 0), session_data.get('classification', 'Unknown'),
                session_data.get('risk_score', 0.0), session_data.get('country', ''),
                session_data.get('city', ''), session_data.get('lat', 0.0),
                session_data.get('lon', 0.0)
            ))
            session_id = cur.fetchone()[0]
        else:
            cur.execute("""
                INSERT INTO sessions (ip, port, service, started_at, login_attempts,
                                    cmd_count, classification, risk_score, country, city, lat, lon)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                session_data['ip'], session_data['port'], session_data['service'],
                session_data['started_at'], session_data.get('login_attempts', 0),
                session_data.get('cmd_count', 0), session_data.get('classification', 'Unknown'),
                session_data.get('risk_score', 0.0), session_data.get('country', ''),
                session_data.get('city', ''), session_data.get('lat', 0.0),
                session_data.get('lon', 0.0)
            ))
            session_id = cur.lastrowid

        conn.commit()
        logger.info("Session logged", extra={
            'extra_data': {
                'session_id': session_id,
                'ip': session_data['ip'],
                'service': session_data['service']
            }
        })
        return session_id

    except Exception as e:
        logger.error(f"Failed to log session: {e}", extra={
            'extra_data': {'error': str(e), 'session_data': session_data}
        })
        conn.rollback()
        raise
    finally:
        _release_db_connection(conn)


def update_session(session_id: int, updates: Dict[str, Any]) -> None:
    """Update session data."""
    conn = _get_db_connection()
    try:
        cur = conn.cursor()

        # Build update query dynamically
        set_parts = []
        values = []
        for key, value in updates.items():
            if key in ['ended_at', 'duration', 'login_attempts', 'cmd_count',
                      'classification', 'risk_score', 'country', 'city', 'lat', 'lon']:
                set_parts.append(f"{key} = ?")
                values.append(value)

        if not set_parts:
            return

        query = f"UPDATE sessions SET {', '.join(set_parts)} WHERE id = ?"
        values.append(session_id)

        if config.get_str('database.type', 'sqlite') == 'postgresql':
            query = query.replace('?', '%s')

        cur.execute(query, values)
        conn.commit()

        logger.debug("Session updated", extra={
            'extra_data': {'session_id': session_id, 'updates': updates}
        })

    except Exception as e:
        logger.error(f"Failed to update session {session_id}: {e}", extra={
            'extra_data': {'error': str(e), 'session_id': session_id}
        })
        conn.rollback()
        raise
    finally:
        _release_db_connection(conn)


def log_command(session_id: int, ip: str, command: str, service: str, output: str = "") -> None:
    """Log a command execution."""
    conn = _get_db_connection()
    try:
        cur = conn.cursor()

        timestamp = datetime.now().isoformat()

        if config.get_str('database.type', 'sqlite') == 'postgresql':
            cur.execute("""
                INSERT INTO commands (session_id, ip, timestamp, command, service, output)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (session_id, ip, timestamp, command, service, output))
        else:
            cur.execute("""
                INSERT INTO commands (session_id, ip, timestamp, command, service, output)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (session_id, ip, timestamp, command, service, output))

        conn.commit()

        logger.debug("Command logged", extra={
            'extra_data': {
                'session_id': session_id,
                'ip': ip,
                'command': command[:100] + '...' if len(command) > 100 else command,
                'service': service
            }
        })

    except Exception as e:
        logger.error(f"Failed to log command: {e}", extra={
            'extra_data': {'error': str(e), 'session_id': session_id}
        })
        conn.rollback()
        raise
    finally:
        _release_db_connection(conn)


def get_sessions(limit: int = 1000, offset: int = 0) -> list:
    """Retrieve sessions from database."""
    conn = _get_db_connection()
    try:
        cur = conn.cursor()

        if config.get_str('database.type', 'sqlite') == 'postgresql':
            cur.execute("""
                SELECT id, ip, port, service, started_at, ended_at, duration,
                       login_attempts, cmd_count, classification, risk_score,
                       country, city, lat, lon
                FROM sessions
                ORDER BY started_at DESC
                LIMIT %s OFFSET %s
            """, (limit, offset))
        else:
            cur.execute("""
                SELECT id, ip, port, service, started_at, ended_at, duration,
                       login_attempts, cmd_count, classification, risk_score,
                       country, city, lat, lon
                FROM sessions
                ORDER BY started_at DESC
                LIMIT ? OFFSET ?
            """, (limit, offset))

        rows = cur.fetchall()
        return [dict(zip([desc[0] for desc in cur.description], row)) for row in rows]

    except Exception as e:
        logger.error(f"Failed to get sessions: {e}", extra={
            'extra_data': {'error': str(e)}
        })
        raise
    finally:
        _release_db_connection(conn)


def get_commands(session_id: Optional[int] = None, limit: int = 1000) -> list:
    """Retrieve commands from database."""
    conn = _get_db_connection()
    try:
        cur = conn.cursor()

        if session_id:
            if config.get_str('database.type', 'sqlite') == 'postgresql':
                cur.execute("""
                    SELECT id, session_id, ip, timestamp, command, service, output
                    FROM commands
                    WHERE session_id = %s
                    ORDER BY timestamp DESC
                    LIMIT %s
                """, (session_id, limit))
            else:
                cur.execute("""
                    SELECT id, session_id, ip, timestamp, command, service, output
                    FROM commands
                    WHERE session_id = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (session_id, limit))
        else:
            if config.get_str('database.type', 'sqlite') == 'postgresql':
                cur.execute("""
                    SELECT id, session_id, ip, timestamp, command, service, output
                    FROM commands
                    ORDER BY timestamp DESC
                    LIMIT %s
                """, (limit,))
            else:
                cur.execute("""
                    SELECT id, session_id, ip, timestamp, command, service, output
                    FROM commands
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (limit,))

        rows = cur.fetchall()
        return [dict(zip([desc[0] for desc in cur.description], row)) for row in rows]

    except Exception as e:
        logger.error(f"Failed to get commands: {e}", extra={
            'extra_data': {'error': str(e)}
        })
        raise
    finally:
        _release_db_connection(conn)


def cleanup_old_data():
    """Clean up old data based on retention policy."""
    try:
        sessions_retention = config.get_int('retention.sessions_days', 90)
        commands_retention = config.get_int('retention.commands_days', 30)

        cutoff_date = datetime.now() - timedelta(days=max(sessions_retention, commands_retention))

        conn = _get_db_connection()
        try:
            cur = conn.cursor()

            # Delete old sessions
            if sessions_retention > 0:
                if config.get_str('database.type', 'sqlite') == 'postgresql':
                    cur.execute("""
                        DELETE FROM sessions
                        WHERE started_at < %s
                    """, (cutoff_date,))
                else:
                    cur.execute("""
                        DELETE FROM sessions
                        WHERE started_at < ?
                    """, (cutoff_date.isoformat(),))

                deleted_sessions = cur.rowcount

            # Delete old commands
            if commands_retention > 0:
                if config.get_str('database.type', 'sqlite') == 'postgresql':
                    cur.execute("""
                        DELETE FROM commands
                        WHERE timestamp < %s
                    """, (cutoff_date,))
                else:
                    cur.execute("""
                        DELETE FROM commands
                        WHERE timestamp < ?
                    """, (cutoff_date.isoformat(),))

                deleted_commands = cur.rowcount

            conn.commit()

            logger.info("Data cleanup completed", extra={
                'extra_data': {
                    'deleted_sessions': deleted_sessions,
                    'deleted_commands': deleted_commands
                }
            })

        finally:
            _release_db_connection(conn)

    except Exception as e:
        logger.error(f"Data cleanup failed: {e}", extra={
            'extra_data': {'error': str(e)}
        })


def create_session(ip: str, port: int, service: str) -> int:
    """Legacy function for backward compatibility."""
    return log_session({
        'ip': ip,
        'port': port,
        'service': service,
        'started_at': datetime.now().isoformat()
    })


def close_session(session_id: int, duration: float = None):
    """Legacy function for backward compatibility."""
    updates = {'ended_at': datetime.now().isoformat()}
    if duration is not None:
        updates['duration'] = duration
    update_session(session_id, updates)


def log_command_legacy(session_id: int, ip: str, command: str, service: str):
    """Legacy function for backward compatibility."""
    log_command(session_id, ip, command, service)
    return session_id


# ── Backward-compatibility aliases for legacy functions below ─────────────────
_lock = _db_lock
_get_conn = _get_db_connection


def close_session(session_id: int, cmd_count: int, login_attempts: int,
                  classification: str, risk_score: float,
                  country: str = "", city: str = "",
                  lat: float = 0.0, lon: float = 0.0):
    with _lock:
        conn = _get_conn()
        cur = conn.cursor()
        ended = datetime.utcnow().isoformat()
        cur.execute("""
            UPDATE sessions SET
                ended_at=?, cmd_count=?, login_attempts=?,
                classification=?, risk_score=?,
                country=?, city=?, lat=?, lon=?
            WHERE id=?
        """, (ended, cmd_count, login_attempts,
              classification, risk_score,
              country, city, lat, lon, session_id))
        cur.execute("SELECT started_at FROM sessions WHERE id=?", (session_id,))
        row = cur.fetchone()
        if row:
            started = datetime.fromisoformat(row[0])
            dur = (datetime.utcnow() - started).total_seconds()
            cur.execute("UPDATE sessions SET duration=? WHERE id=?", (dur, session_id))
        conn.commit()
        conn.close()


def log_command(session_id: int, ip: str, command: str, service: str):
    with _lock:
        conn = _get_conn()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO commands (session_id, ip, timestamp, command, service) VALUES (?,?,?,?,?)",
            (session_id, ip, datetime.utcnow().isoformat(), command, service),
        )
        conn.commit()
        conn.close()


def log_alert(ip: str, level: str, message: str):
    with _lock:
        conn = _get_conn()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO alerts (ip, timestamp, level, message) VALUES (?,?,?,?)",
            (ip, datetime.utcnow().isoformat(), level, message),
        )
        conn.commit()
        conn.close()


def fetch_recent_commands(limit: int = 100):
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT c.timestamp, c.ip, c.service, c.command
        FROM commands c
        ORDER BY c.id DESC LIMIT ?
    """, (limit,))
    rows = cur.fetchall()
    conn.close()
    return rows


def fetch_sessions(limit: int = 500):
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT ip, port, service, started_at, ended_at, duration,
               login_attempts, cmd_count, classification, risk_score,
               country, city, lat, lon
        FROM sessions ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = cur.fetchall()
    conn.close()
    return rows


def fetch_alerts(limit: int = 100):
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("SELECT timestamp, ip, level, message FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
    rows = cur.fetchall()
    conn.close()
    return rows


def get_stats():
    conn = _get_conn()
    cur = conn.cursor()
    stats = {}
    cur.execute("SELECT COUNT(*) FROM sessions")
    stats["total_sessions"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(DISTINCT ip) FROM sessions")
    stats["unique_ips"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM commands")
    stats["total_commands"] = cur.fetchone()[0]
    cur.execute("SELECT classification, COUNT(*) as c FROM sessions GROUP BY classification ORDER BY c DESC")
    stats["by_class"] = cur.fetchall()
    cur.execute("SELECT ip, COUNT(*) as c FROM sessions GROUP BY ip ORDER BY c DESC LIMIT 1")
    row = cur.fetchone()
    stats["top_attacker"] = row[0] if row else "N/A"
    cur.execute("SELECT COUNT(*) FROM sessions WHERE ended_at IS NULL")
    stats["active_sessions"] = cur.fetchone()[0]
    cur.execute("SELECT AVG(risk_score) FROM sessions WHERE risk_score > 0")
    avg = cur.fetchone()[0]
    stats["avg_risk"] = round(avg, 1) if avg else 0.0
    cur.execute("SELECT MAX(risk_score) FROM sessions")
    mx = cur.fetchone()[0]
    stats["max_risk"] = round(mx, 1) if mx else 0.0
    cur.execute("SELECT COUNT(*) FROM alerts WHERE level='CRITICAL'")
    stats["critical_alerts"] = cur.fetchone()[0]
    conn.close()
    return stats


def fetch_ip_profile(ip: str) -> dict:
    """Get full profile for a specific attacker IP."""
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("""
        SELECT COUNT(*) as sessions, SUM(cmd_count) as total_cmds,
               MAX(risk_score) as max_risk, AVG(risk_score) as avg_risk,
               GROUP_CONCAT(DISTINCT service) as services,
               GROUP_CONCAT(DISTINCT classification) as classes,
               MAX(country) as country, MAX(city) as city,
               MIN(started_at) as first_seen, MAX(started_at) as last_seen
        FROM sessions WHERE ip=?
    """, (ip,))
    row = cur.fetchone()
    cur.execute("SELECT command, timestamp FROM commands WHERE ip=? ORDER BY id DESC LIMIT 20", (ip,))
    cmds = cur.fetchall()
    conn.close()
    if not row or row[0] == 0:
        return {}
    return {
        "ip": ip, "sessions": row[0], "total_cmds": row[1] or 0,
        "max_risk": row[2] or 0, "avg_risk": round(row[3] or 0, 1),
        "services": row[4] or "", "classes": row[5] or "",
        "country": row[6] or "", "city": row[7] or "",
        "first_seen": row[8] or "", "last_seen": row[9] or "",
        "recent_commands": cmds,
    }


def export_sessions_csv() -> str:
    """Return sessions as CSV string."""
    import csv, io
    rows = fetch_sessions(limit=10000)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["IP","Port","Service","Started","Ended","Duration(s)",
                "LoginAttempts","Commands","Classification","RiskScore",
                "Country","City","Lat","Lon"])
    w.writerows(rows)
    return buf.getvalue()


def purge_old_data(days: int = 7):
    """Delete sessions older than N days."""
    with _lock:
        conn = _get_conn()
        cur = conn.cursor()
        cutoff = datetime.utcnow().isoformat()[:10]
        cur.execute("DELETE FROM sessions WHERE started_at < ?", (cutoff,))
        cur.execute("DELETE FROM commands WHERE timestamp < ?", (cutoff,))
        cur.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
        deleted = cur.rowcount
        conn.commit()
        conn.close()
    return deleted
