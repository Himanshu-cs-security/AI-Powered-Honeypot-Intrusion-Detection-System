"""
honeypot/ssh_server.py — Fake SSH server on port 2222.

Behaviour:
  - Sends realistic OpenSSH banner
  - Accepts any username/password (after 1-3 fake auth rounds)
  - Spawns FakeShell on successful "login"
  - Logs all login attempts and shell commands
  - Geo-locates attacker IP on connect
"""

import socket
import threading
import time
import random

from core import logger, geo
from core.session import Session, session_manager
from honeypot.fake_shell import FakeShell
from ai.classifier import classify_session

HOST = "0.0.0.0"
PORT = 2222
MAX_CONNECTIONS = 50

_running = False
_server_socket = None


def _handle_client(client: socket.socket, addr):
    ip, port = addr[0], addr[1]
    print(f"[SSH] Connection from {ip}:{port}")

    # Geo lookup (async so it doesn't block accept loop)
    geo_info = geo.lookup(ip)

    # Create DB session
    session_id = logger.create_session(ip, PORT, "SSH")
    session = Session(
        ip=ip, port=PORT, service="SSH",
        session_id=session_id,
        country=geo_info["country"],
        city=geo_info["city"],
        lat=geo_info["lat"],
        lon=geo_info["lon"],
    )
    session.country = geo_info["country"]
    session.city = geo_info["city"]
    session.lat = geo_info["lat"]
    session.lon = geo_info["lon"]
    session_manager.add(session)

    try:
        # ── SSH Banner ────────────────────────────────────────────────────────
        client.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")

        # ── Fake auth loop ────────────────────────────────────────────────────
        max_attempts = random.randint(1, 3)   # Accept after 1-3 tries
        attempts = 0
        authenticated = False

        for attempt in range(5):
            try:
                client.settimeout(30)
                data = client.recv(1024).decode("utf-8", errors="replace").strip()
            except Exception:
                break

            if not data:
                continue

            attempts += 1
            session.login_attempts += 1

            # Log each credential attempt
            logger.log_command(session_id, ip, f"[AUTH] {data}", "SSH")
            session.add_command(f"AUTH:{data}")

            if attempts >= max_attempts:
                # "Accept" the login
                client.sendall(b"\r\nLogin successful.\r\n")
                authenticated = True
                break
            else:
                time.sleep(random.uniform(0.3, 1.0))
                client.sendall(b"Permission denied, please try again.\r\n")
                client.sendall(b"Password: ")

        if authenticated:
            logger.log_alert(ip, "MEDIUM", f"SSH login accepted after {attempts} attempt(s)")
            shell = FakeShell(client, ip, session_id, session)
            shell.run()

    except Exception as e:
        print(f"[SSH] Error with {ip}: {e}")
    finally:
        # Classify and close session
        classification, risk = classify_session(session)
        session.classification = classification
        session.risk_score = risk
        logger.close_session(
            session_id,
            cmd_count=len(session.commands),
            login_attempts=session.login_attempts,
            classification=classification,
            risk_score=risk,
            country=session.country,
            city=session.city,
            lat=session.lat,
            lon=session.lon,
        )
        session_manager.remove(ip)
        try:
            client.close()
        except Exception:
            pass
        print(f"[SSH] Session closed for {ip} — {classification} (risk={risk:.1f})")


def start():
    global _running, _server_socket
    _running = True
    _server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _server_socket.bind((HOST, PORT))
    _server_socket.listen(MAX_CONNECTIONS)
    print(f"[SSH] Honeypot listening on {HOST}:{PORT}")

    while _running:
        try:
            _server_socket.settimeout(1.0)
            client, addr = _server_socket.accept()
            t = threading.Thread(target=_handle_client, args=(client, addr), daemon=True)
            t.start()
        except socket.timeout:
            continue
        except Exception as e:
            if _running:
                print(f"[SSH] Accept error: {e}")
            break


def stop():
    global _running
    _running = False
    if _server_socket:
        try:
            _server_socket.close()
        except Exception:
            pass
