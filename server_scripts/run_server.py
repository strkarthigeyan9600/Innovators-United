#!/usr/bin/env python3
"""
ARES Server Runner for Raspberry Pi / Server System
Starts Uvicorn server bound to 0.0.0.0:8000 and displays network IP addresses.
"""

import os
import sys
import socket
import subprocess
import signal
import time

GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def get_local_ips():
    ips = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            if not ip.startswith("127.") and ":" not in ip:
                if ip not in ips:
                    ips.append(ip)
    except Exception:
        pass
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            if ip not in ips:
                ips.append(ip)
        except Exception:
            ips.append("127.0.0.1")
    return ips


def main():
    server_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
    env = os.environ.copy()
    mode = os.getenv("ARES_PROTECTION_ENABLED", "1")
    env["ARES_PROTECTION_ENABLED"] = mode

    local_ips = get_local_ips()

    print(f"\n{CYAN}{BOLD}========================================================================={RESET}")
    print(f"{CYAN}{BOLD}          🛡️ ARES AUTONOMOUS CYBER DEFENSE GATEWAY (PI SERVER)          {RESET}")
    print(f"{CYAN}{BOLD}========================================================================={RESET}")
    print(f"{GREEN}  Protection Mode: {'ENABLED (Protected)' if mode == '1' else 'DISABLED (Unprotected)'}{RESET}")
    print(f"{YELLOW}  Listening Address: 0.0.0.0:8000{RESET}")
    print(f"\n{BOLD}  Available Network Endpoints for Client & Attacker:{RESET}")
    for ip in local_ips:
        print(f"   • API Endpoint: {CYAN}http://{ip}:8000/api/v1/secure-endpoint{RESET}")
        print(f"   • Live Jury Dashboard: {GREEN}http://{ip}:8000/{RESET}")
    print(f"{CYAN}{BOLD}========================================================================={RESET}\n")

    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"],
        cwd=server_dir,
        env=env,
        text=True,
    )
    try:
        time.sleep(2)
        print(f"{GREEN}✔ Server is active and listening for incoming traffic.{RESET}")
        print(f"{YELLOW}Press Ctrl+C to stop server.{RESET}\n")
        proc.wait()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}Stopping ARES Server...{RESET}")
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=5)


if __name__ == "__main__":
    main()
