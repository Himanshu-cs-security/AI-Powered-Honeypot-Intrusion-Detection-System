"""
main.py — Entry point for the Adaptive Honeypot with AI-Driven Deception.

Starts all honeypot servers concurrently in background threads:
  - SSH  on port 2222
  - HTTP on port 8080
  - FTP  on port 2121

Press Ctrl+C to stop all servers.
"""

import sys
import os
import threading
import time
import signal

# Ensure project root is in path
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.logger import init_db
from honeypot import ssh_server, http_server, ftp_server

BANNER = r"""
  _   _                          ____  _     _      _     _ 
 | | | | ___  _ __   ___ _   _ / ___|| |__ (_) ___| | __| |
 | |_| |/ _ \| '_ \ / _ \ | | |\___ \| '_ \| |/ _ \ |/ _` |
 |  _  | (_) | | | |  __/ |_| | ___) | | | | |  __/ | (_| |
 |_| |_|\___/|_| |_|\___|\__, ||____/|_| |_|_|\___|_|\__,_|
                          |___/                              
  AI-Driven Deception Platform  v1.0
  ─────────────────────────────────────────────────────────
"""


def main():
    print(BANNER)

    # Initialize database
    init_db()
    print("[CORE] Database initialized.")

    # Pre-train AI model (first run only)
    print("[AI] Checking model...")
    from ai.classifier import _load_model
    _load_model()

    # Start servers in daemon threads
    servers = [
        ("SSH",  ssh_server.start),
        ("HTTP", http_server.start),
        ("FTP",  ftp_server.start),
    ]

    threads = []
    for name, fn in servers:
        t = threading.Thread(target=fn, name=name, daemon=True)
        t.start()
        threads.append(t)
        time.sleep(0.3)  # stagger startup

    print("\n[CORE] All honeypot services started.")
    print("[CORE] Dashboard: streamlit run dashboard/app.py")
    print("[CORE] Simulator:  python tests/simulate_attack.py")
    print("[CORE] Press Ctrl+C to stop.\n")

    # Keep main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[CORE] Shutting down...")
        ssh_server.stop()
        http_server.stop()
        ftp_server.stop()
        print("[CORE] All services stopped. Goodbye.")


if __name__ == "__main__":
    main()
