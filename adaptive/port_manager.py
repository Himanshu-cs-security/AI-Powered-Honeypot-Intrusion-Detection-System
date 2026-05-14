"""
adaptive/port_manager.py — Dynamic bait port management.

Logic:
  - Maintains a pool of "bait" ports (random high ports)
  - When a Scanner is detected → open a new bait port immediately
  - Bait ports auto-close after a TTL (default 5 minutes)
  - Exposes status for the dashboard

The bait ports are simple echo servers — they accept connections and
log any data received, then tarpit the attacker.
"""

import socket
import threading
import time
import random
from core import logger

_bait_ports: dict = {}   # port → {"socket": ..., "expires_at": float, "hits": int}
_lock = threading.Lock()

TTL_SECONDS = 300        # Bait port stays open for 5 minutes
BAIT_PORT_RANGE = (9000, 9999)


def _bait_handler(client: socket.socket, addr, port: int):
    ip = addr[0]
    print(f"[ADAPT] Bait port {port} hit by {ip}")
    logger.log_alert(ip, "HIGH", f"Attacker connected to bait port {port}")
    logger.log_command(
        logger.create_session(ip, port, "BAIT"),
        ip, f"[BAIT PORT {port}] connection", "BAIT"
    )
    try:
        client.sendall(b"SSH-2.0-OpenSSH_7.4\r\n")
        time.sleep(random.uniform(5, 15))   # tarpit
    except Exception:
        pass
    finally:
        with _lock:
            if port in _bait_ports:
                _bait_ports[port]["hits"] += 1
        try:
            client.close()
        except Exception:
            pass


def _bait_server_loop(srv_socket: socket.socket, port: int):
    while True:
        with _lock:
            if port not in _bait_ports:
                break
            if time.time() > _bait_ports[port]["expires_at"]:
                break
        try:
            srv_socket.settimeout(1.0)
            client, addr = srv_socket.accept()
            threading.Thread(target=_bait_handler, args=(client, addr, port), daemon=True).start()
        except socket.timeout:
            continue
        except Exception:
            break
    # Cleanup
    with _lock:
        _bait_ports.pop(port, None)
    try:
        srv_socket.close()
    except Exception:
        pass
    print(f"[ADAPT] Bait port {port} closed.")


def open_bait_port() -> int:
    """Open a random bait port. Returns the port number."""
    with _lock:
        existing = set(_bait_ports.keys())

    attempt = 0
    while attempt < 20:
        port = random.randint(*BAIT_PORT_RANGE)
        if port in existing:
            attempt += 1
            continue
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", port))
            srv.listen(5)
            entry = {"socket": srv, "expires_at": time.time() + TTL_SECONDS, "hits": 0}
            with _lock:
                _bait_ports[port] = entry
            t = threading.Thread(target=_bait_server_loop, args=(srv, port), daemon=True)
            t.start()
            print(f"[ADAPT] Bait port {port} opened (TTL={TTL_SECONDS}s)")
            return port
        except OSError:
            attempt += 1
            continue

    return -1


def close_all_bait_ports():
    with _lock:
        ports = list(_bait_ports.keys())
    for port in ports:
        with _lock:
            if port in _bait_ports:
                _bait_ports[port]["expires_at"] = 0  # trigger close on next tick
                try:
                    _bait_ports[port]["socket"].close()
                except Exception:
                    pass


def get_status() -> list:
    """Returns list of dicts describing active bait ports."""
    with _lock:
        now = time.time()
        return [
            {
                "port": p,
                "expires_in": max(0, int(info["expires_at"] - now)),
                "hits": info["hits"],
            }
            for p, info in _bait_ports.items()
        ]
