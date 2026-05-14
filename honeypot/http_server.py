"""
honeypot/http_server.py — Fake HTTP honeypot on port 8080.

Lures attackers with fake:
  - /wp-admin  (WordPress admin)
  - /phpmyadmin
  - /admin
  - /login
  - Captures all POST form data (credentials)
"""

import socket
import threading
import urllib.parse
from datetime import datetime

from core import logger, geo
from core.session import Session, session_manager
from ai.classifier import classify_session

HOST = "0.0.0.0"
PORT = 8080

_running = False
_server_socket = None

# ── Fake HTML Pages ────────────────────────────────────────────────────────────

_LOGIN_HTML = """HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n
<!DOCTYPE html>
<html>
<head><title>WordPress &rsaquo; Login</title>
<style>
body{{background:#f0f0f1;font-family:Arial,sans-serif;}}
.login-form{{width:320px;margin:80px auto;background:#fff;padding:26px;border-radius:4px;box-shadow:0 1px 3px rgba(0,0,0,.2)}}
input{{width:100%;padding:8px;margin:8px 0;box-sizing:border-box;border:1px solid #ddd;}}
.btn{{background:#2271b1;color:#fff;border:none;width:100%;padding:10px;cursor:pointer;font-size:14px;border-radius:3px;}}
h1{{text-align:center;color:#3c434a;}}
</style></head>
<body>
<div class="login-form">
<h1>&#128274; Admin Login</h1>
<form method="POST">
<label>Username</label><input name="log" type="text" placeholder="Username"/>
<label>Password</label><input name="pwd" type="password" placeholder="Password"/>
<input class="btn" type="submit" value="Log In"/>
</form>
<p style="text-align:center;font-size:12px;color:#888;">WordPress 6.4.3 &bull; Secured</p>
</div></body></html>"""

_REDIRECT_404 = "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n<h1>404 Not Found</h1>"
_REDIRECT_302 = "HTTP/1.1 302 Found\r\nLocation: /wp-admin/\r\n\r\n"


def _parse_request(raw: str):
    lines = raw.split("\r\n")
    if not lines:
        return None, None, None, {}
    first = lines[0].split()
    if len(first) < 2:
        return None, None, None, {}
    method, path = first[0], first[1]
    headers = {}
    body = ""
    in_body = False
    for line in lines[1:]:
        if line == "":
            in_body = True
            continue
        if in_body:
            body += line
        else:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
    return method, path, body, headers


def _handle_client(client: socket.socket, addr):
    ip = addr[0]
    geo_info = geo.lookup(ip)
    session_id = logger.create_session(ip, PORT, "HTTP")
    session = Session(ip=ip, port=PORT, service="HTTP", session_id=session_id,
                      country=geo_info["country"], city=geo_info["city"],
                      lat=geo_info["lat"], lon=geo_info["lon"])
    session_manager.add(session)

    try:
        client.settimeout(15)
        raw = b""
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            raw += chunk
            if b"\r\n\r\n" in raw:
                if b"Content-Length" not in raw:
                    break
                # Wait for body
                header_end = raw.index(b"\r\n\r\n") + 4
                header_section = raw[:header_end].decode("utf-8", errors="replace")
                for line in header_section.split("\r\n"):
                    if line.lower().startswith("content-length:"):
                        cl = int(line.split(":", 1)[1].strip())
                        body_so_far = raw[header_end:]
                        while len(body_so_far) < cl:
                            body_so_far += client.recv(4096)
                        raw = raw[:header_end] + body_so_far
                        break
                break

        decoded = raw.decode("utf-8", errors="replace")
        method, path, body, headers = _parse_request(decoded)

        if not method:
            return

        log_entry = f"{method} {path}"
        print(f"[HTTP] {ip} -> {log_entry}")
        logger.log_command(session_id, ip, log_entry, "HTTP")
        session.add_command(log_entry)

        # Capture POST credentials
        if method == "POST" and body:
            params = urllib.parse.parse_qs(body)
            creds = {k: v[0] for k, v in params.items()}
            cred_str = " | ".join(f"{k}={v}" for k, v in creds.items())
            logger.log_command(session_id, ip, f"[CREDS] {cred_str}", "HTTP")
            logger.log_alert(ip, "HIGH", f"Credential capture via HTTP POST: {cred_str}")
            session.add_command(f"CREDS:{cred_str}")
            # Send fake "wrong password" page
            client.sendall(_LOGIN_HTML.replace("</form>",
                '<p style="color:red">ERROR: Invalid username or password.</p></form>').encode())
            return

        # Route handling
        if path in ("/wp-admin", "/wp-admin/", "/admin", "/login", "/phpmyadmin",
                     "/phpmyadmin/", "/administrator", "/"):
            client.sendall(_LOGIN_HTML.encode())
        else:
            client.sendall(_REDIRECT_404.encode())

    except Exception as e:
        pass
    finally:
        classification, risk = classify_session(session)
        logger.close_session(session_id,
                             cmd_count=len(session.commands),
                             login_attempts=session.login_attempts,
                             classification=classification,
                             risk_score=risk,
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
    print(f"[HTTP] Honeypot listening on {HOST}:{PORT}")
    while _running:
        try:
            _server_socket.settimeout(1.0)
            client, addr = _server_socket.accept()
            threading.Thread(target=_handle_client, args=(client, addr), daemon=True).start()
        except socket.timeout:
            continue
        except Exception as e:
            if _running:
                print(f"[HTTP] Error: {e}")
            break


def stop():
    global _running
    _running = False
    if _server_socket:
        try:
            _server_socket.close()
        except Exception:
            pass
