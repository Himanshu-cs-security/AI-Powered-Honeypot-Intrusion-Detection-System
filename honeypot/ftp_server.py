"""
honeypot/ftp_server.py — Fake FTP server on port 2121.
(Port 21 requires admin on Windows; 2121 works without elevation)

Accepts any credentials, shows fake directory listing, logs all commands.
"""

import socket
import threading

from core import logger, geo
from core.session import Session, session_manager
from ai.classifier import classify_session

HOST = "0.0.0.0"
PORT = 2121

_running = False
_server_socket = None

FAKE_FILES = [
    "backup_2024.tar.gz",
    "database_dump.sql",
    "config.php",
    "passwords.txt",
    "private_key.pem",
]


def _list_response():
    lines = []
    for f in FAKE_FILES:
        lines.append(f"-rw-r--r-- 1 root root 102400 Apr 01 2025 {f}")
    return "\r\n".join(lines)


def _handle_client(client: socket.socket, addr):
    ip = addr[0]
    geo_info = geo.lookup(ip)
    session_id = logger.create_session(ip, PORT, "FTP")
    session = Session(ip=ip, port=PORT, service="FTP", session_id=session_id,
                      country=geo_info["country"], city=geo_info["city"],
                      lat=geo_info["lat"], lon=geo_info["lon"])
    session_manager.add(session)

    def send(msg: str):
        try:
            client.sendall((msg + "\r\n").encode())
        except Exception:
            pass

    try:
        send("220 FTP server ready (vsftpd 3.0.5)")
        client.settimeout(60)

        authenticated = False
        username = ""

        while True:
            try:
                data = client.recv(1024).decode("utf-8", errors="replace").strip()
            except Exception:
                break
            if not data:
                break

            logger.log_command(session_id, ip, data, "FTP")
            session.add_command(data)
            print(f"[FTP] {ip} -> {data}")

            upper = data.upper()

            if upper.startswith("USER"):
                username = data[5:].strip()
                send("331 Password required for " + username)
            elif upper.startswith("PASS"):
                session.login_attempts += 1
                send("230 Login successful.")
                authenticated = True
            elif upper == "SYST":
                send("215 UNIX Type: L8")
            elif upper == "PWD":
                send('257 "/" is the current directory')
            elif upper.startswith("TYPE"):
                send("200 Switching to Binary mode.")
            elif upper.startswith("PASV"):
                send("227 Entering Passive Mode (127,0,0,1,19,136)")
            elif upper.startswith("LIST") or upper.startswith("NLST"):
                send("150 Here comes the directory listing.")
                send(_list_response())
                send("226 Directory send OK.")
            elif upper.startswith("RETR"):
                fname = data[5:].strip()
                logger.log_alert(ip, "HIGH", f"FTP file download attempt: {fname}")
                send("150 Opening BINARY mode data connection.")
                send("226 Transfer complete.")
            elif upper.startswith("STOR"):
                fname = data[5:].strip()
                logger.log_alert(ip, "CRITICAL", f"FTP file upload attempt: {fname}")
                send("150 Ok to send data.")
                send("226 Transfer complete.")
            elif upper in ("QUIT", "BYE"):
                send("221 Goodbye.")
                break
            else:
                send("500 Unknown command.")

    except Exception:
        pass
    finally:
        classification, risk = classify_session(session)
        logger.close_session(session_id,
                             cmd_count=len(session.commands),
                             login_attempts=session.login_attempts,
                             classification=classification, risk_score=risk,
                             country=session.country, city=session.city,
                             lat=session.lat, lon=session.lon)
        session_manager.remove(ip)
        try:
            client.close()
        except Exception:
            pass


def start():
    global _running, _server_socket
    _running = True
    _server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _server_socket.bind((HOST, PORT))
    _server_socket.listen(50)
    print(f"[FTP] Honeypot listening on {HOST}:{PORT}")
    while _running:
        try:
            _server_socket.settimeout(1.0)
            client, addr = _server_socket.accept()
            threading.Thread(target=_handle_client, args=(client, addr), daemon=True).start()
        except socket.timeout:
            continue
        except Exception as e:
            if _running:
                print(f"[FTP] Error: {e}")
            break


def stop():
    global _running
    _running = False
    if _server_socket:
        try:
            _server_socket.close()
        except Exception:
            pass
