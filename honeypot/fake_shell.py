"""
honeypot/fake_shell.py — Fake Linux shell for deep attacker deception.

Features:
  - Realistic Ubuntu prompt with fake username/hostname
  - Fake filesystem: /etc/passwd, /etc/shadow, /var/log/auth.log, etc.
  - Tarpitting: artificial delays on known bot commands
  - 30+ supported commands
  - Logs every command via core.logger
"""

import time
import random
import threading
from core import logger


# ── Fake filesystem ───────────────────────────────────────────────────────────
FAKE_FS = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "mysql:x:105:109:MySQL Server,,,:/nonexistent:/bin/false\n"
    ),
    "/etc/shadow": (
        "root:$6$rounds=5000$randomsalt$FakeHashedPasswordHere:18000:0:99999:7:::\n"
        "ubuntu:$6$rounds=5000$anothersalt$AnotherFakeHash:18500:0:99999:7:::\n"
    ),
    "/etc/hostname": "ubuntu-server\n",
    "/etc/os-release": (
        'NAME="Ubuntu"\nVERSION="20.04.6 LTS (Focal Fossa)"\n'
        'ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 20.04.6 LTS"\n'
        'VERSION_ID="20.04"\nHOME_URL="https://www.ubuntu.com/"\n'
    ),
    "/var/log/auth.log": (
        "Apr  1 10:23:11 ubuntu sshd[1234]: Accepted password for root from 192.168.1.5 port 49221 ssh2\n"
        "Apr  1 10:24:58 ubuntu sshd[1235]: Failed password for ubuntu from 10.0.0.3 port 52314 ssh2\n"
        "Apr  1 10:25:01 ubuntu sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash\n"
    ),
    "/etc/crontab": (
        "# /etc/crontab: system-wide crontab\n"
        "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
        "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
        "0  2 * * 0 root test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n"
    ),
    "/root/.bash_history": (
        "ls -la\nwhoami\nifconfig\ncrontab -l\ncat /etc/passwd\n"
        "cd /var/www/html\nls -la\nvim index.php\nmysql -u root -p\n"
    ),
    "/proc/version": (
        "Linux version 5.4.0-150-generic (buildd@lcy02-amd64-004) "
        "(gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.1)) "
        "#167-Ubuntu SMP Mon May 15 17:35:05 UTC 2023\n"
    ),
}

DIR_CONTENTS = {
    "/":            ["bin", "boot", "dev", "etc", "home", "lib", "media", "mnt", "opt", "proc", "root", "run", "srv", "sys", "tmp", "usr", "var"],
    "/root":        ["bash_history", ".bashrc", ".profile", "secret.txt", "backup.tar.gz"],
    "/home":        ["ubuntu", "john"],
    "/home/ubuntu": [".bashrc", ".profile", "notes.txt"],
    "/etc":         ["passwd", "shadow", "hostname", "os-release", "crontab", "ssh", "apt"],
    "/var/log":     ["auth.log", "syslog", "kern.log", "dpkg.log"],
    "/var/www/html":["index.php", "config.php", "wp-config.php", "wp-admin"],
    "/tmp":         ["systemd-private-abc", ".X11-unix", "upd4t3.sh"],
}

FAKE_PROCESSES = (
    "  PID TTY          TIME CMD\n"
    "    1 ?        00:00:02 systemd\n"
    "  234 ?        00:00:00 sshd\n"
    "  891 pts/0    00:00:00 bash\n"
    "  932 pts/0    00:00:00 ps\n"
)

NETWORK_INFO = (
    "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
    "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n"
    "        ether 08:00:27:4e:61:a9  txqueuelen 1000  (Ethernet)\n"
    "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
    "        inet 127.0.0.1  netmask 255.0.0.0\n"
)


# ── Shell class ───────────────────────────────────────────────────────────────
class FakeShell:
    def __init__(self, client_socket, ip: str, session_id: int, session):
        self.sock = client_socket
        self.ip = ip
        self.session_id = session_id
        self.session = session
        self.cwd = "/root"
        self.hostname = "ubuntu-server"
        self.user = "root"
        self.running = True

    def _send(self, data: str):
        try:
            self.sock.sendall(data.encode("utf-8", errors="replace"))
        except Exception:
            self.running = False

    def _prompt(self) -> str:
        return f"{self.user}@{self.hostname}:{self.cwd}# "

    def _tarpit(self, seconds: float = 2.0):
        """Intentionally delay response to frustrate bots."""
        time.sleep(seconds)

    def _resolve_path(self, path: str) -> str:
        if path.startswith("/"):
            return path.rstrip("/") or "/"
        parts = self.cwd.split("/")
        for p in path.split("/"):
            if p == "..":
                if len(parts) > 1:
                    parts.pop()
            elif p and p != ".":
                parts.append(p)
        return "/".join(parts) or "/"

    def _handle_command(self, raw: str) -> str:
        parts = raw.strip().split()
        if not parts:
            return ""
        cmd = parts[0]
        args = parts[1:]

        # Log it
        logger.log_command(self.session_id, self.ip, raw.strip(), "SSH")
        self.session.add_command(raw.strip())

        # ── Commands ──────────────────────────────────────────────────────────
        if cmd in ("ls", "dir"):
            target = self._resolve_path(args[0]) if args else self.cwd
            contents = DIR_CONTENTS.get(target, ["No such file or directory"])
            if "-la" in args or "-l" in args:
                lines = ["total 48"]
                for item in contents:
                    size = random.randint(100, 99999)
                    lines.append(f"-rw-r--r-- 1 root root {size:6d} Apr  1 10:00 {item}")
                return "\n".join(lines)
            return "  ".join(contents)

        elif cmd == "pwd":
            return self.cwd

        elif cmd == "cd":
            target = args[0] if args else "/root"
            new_path = self._resolve_path(target)
            if new_path in DIR_CONTENTS or new_path == "/root":
                self.cwd = new_path
                return ""
            return f"bash: cd: {target}: No such file or directory"

        elif cmd == "cat":
            if not args:
                return ""
            path = self._resolve_path(args[0])
            if path in FAKE_FS:
                return FAKE_FS[path].rstrip()
            # Construct on the fly for common patterns
            if args[0] in ("secret.txt",):
                return "DB_PASS=admin123\nAPI_KEY=sk-FAKE-KEY-ABC123\nSECRET=honeypot_was_here"
            if args[0] in ("wp-config.php", "config.php"):
                return "<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wp_user');\ndefine('DB_PASSWORD', 'Sup3rS3cur3!');\n?>"
            return f"cat: {args[0]}: No such file or directory"

        elif cmd == "whoami":
            return self.user

        elif cmd == "id":
            return "uid=0(root) gid=0(root) groups=0(root)"

        elif cmd == "uname":
            if "-a" in args:
                return "Linux ubuntu-server 5.4.0-150-generic #167-Ubuntu SMP Mon May 15 17:35:05 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
            return "Linux"

        elif cmd == "hostname":
            return self.hostname

        elif cmd in ("ifconfig", "ip"):
            return NETWORK_INFO.strip()

        elif cmd in ("ps", "ps aux", "top"):
            return FAKE_PROCESSES.strip()

        elif cmd in ("wget", "curl"):
            # Tarpit download attempts
            url = args[0] if args else "unknown"
            logger.log_alert(self.ip, "HIGH", f"Download attempt: {cmd} {url}")
            self._send(f"--{datetime.now_str()} --  {url}\nConnecting to server... ")
            self._tarpit(random.uniform(3, 7))
            return "Connection timed out."

        elif cmd == "history":
            return FAKE_FS.get("/root/.bash_history", "").strip()

        elif cmd in ("netstat", "ss"):
            return (
                "Active Internet connections (only servers)\n"
                "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
                "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
                "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n"
                "tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN\n"
            )

        elif cmd in ("sudo", "su"):
            return "[sudo] password for ubuntu: \nSorry, try again."

        elif cmd == "python3" or cmd == "python":
            return "Python 3.8.10 (default, Mar 13 2023, 10:26:41) [GCC 9.4.0]\n>>> "

        elif cmd in ("exit", "quit", "logout"):
            self.running = False
            return "logout"

        elif cmd == "clear":
            return "\033[2J\033[H"

        elif cmd == "echo":
            return " ".join(args)

        elif cmd in ("service", "systemctl"):
            return "System has not been booted with systemd as init system (PID 1). Can't operate."

        elif cmd == "find":
            return (
                "/root/secret.txt\n/var/www/html/config.php\n"
                "/home/ubuntu/notes.txt\n/tmp/upd4t3.sh"
            )

        elif cmd in ("apt", "apt-get", "yum", "pacman"):
            self._tarpit(1.5)
            return "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)"

        elif cmd in ("crontab",):
            return FAKE_FS.get("/etc/crontab", "").strip()

        elif cmd in ("env", "printenv"):
            return (
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                "HOME=/root\nUSER=root\nSHELL=/bin/bash\nLOGNAME=root\n"
                "TERM=xterm-256color\n"
            )

        else:
            return f"bash: {cmd}: command not found"

    def run(self):
        """Main shell loop."""
        banner = (
            "\r\n"
            "Welcome to Ubuntu 20.04.6 LTS (GNU/Linux 5.4.0-150-generic x86_64)\r\n"
            "\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            "\r\n"
            "Last login: Tue Apr  1 08:22:11 2025 from 192.168.1.100\r\n"
            "\r\n"
        )
        self._send(banner)
        self._send(self._prompt())

        buffer = ""
        while self.running:
            try:
                self.sock.settimeout(120)
                chunk = self.sock.recv(1024).decode("utf-8", errors="replace")
                if not chunk:
                    break
                buffer += chunk
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip("\r")
                    response = self._handle_command(line)
                    if response:
                        self._send(response + "\r\n")
                    if self.running:
                        self._send(self._prompt())
            except Exception:
                break


class datetime:
    @staticmethod
    def now_str():
        import datetime as _dt
        return _dt.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
