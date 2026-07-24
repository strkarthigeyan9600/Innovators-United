#!/usr/bin/env python3
"""
ARES Legitimate Client Demonstration Suite
Execute from the Client System to show baseline operational traffic.
"""

import os
import sys
import time
import requests

SERVER_URL = os.getenv("ARES_SERVER_URL", "http://127.0.0.1:8000/api/v1/secure-endpoint")
API_KEY = os.getenv("ARES_API_KEY", "ares_secure_key_2026")

GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def print_banner():
    print(f"\n{GREEN}{BOLD}========================================================================={RESET}")
    print(f"{GREEN}{BOLD}                 ✅ ARES LEGITIMATE CLIENT DEMO SUITE                    {RESET}")
    print(f"{CYAN} Target Gateway: {SERVER_URL}{RESET}")
    print(f"{GREEN}{BOLD}========================================================================={RESET}\n")


def send_clean_request(index):
    headers = {
        "X-API-Key": API_KEY,
        "User-Agent": "Mozilla/5.0 (Legitimate-Partner-App/1.0)",
        "X-Country": "US",
        "X-ASN": "AS7922"
    }
    payload = {
        "action": "query_inventory",
        "user_id": f"valid_user_{index}",
        "session_token": "valid_active_session_hash",
        "timestamp": time.time()
    }

    try:
        start = time.time()
        response = requests.post(SERVER_URL, headers=headers, json=payload, timeout=5)
        latency = (time.time() - start) * 1000

        if response.status_code == 200:
            data = response.json()
            analysis = data.get("security_analysis", {})
            risk = analysis.get("risk_score", 0)
            action = analysis.get("policy_decision", {}).get("action", "ALLOW")
            mode = data.get("mode", "protected")
            print(f"  [{index:02d}] {GREEN}HTTP 200 OK{RESET} | Mode: {CYAN}{mode}{RESET} | Action: {GREEN}{action}{RESET} | Risk Score: {GREEN}{risk:.1f}{RESET} | Latency: {latency:.1f}ms")
        else:
            print(f"  [{index:02d}] Status {response.status_code} | {response.text[:80]}")
    except Exception as exc:
        print(f"  [{index:02d}] Connection Error: {exc}")


def main():
    print_banner()
    print(f"{CYAN}Simulating legitimate user application sending authentic API traffic...{RESET}\n")

    count = 1
    while True:
        try:
            send_clean_request(count)
            count += 1
            time.sleep(2.0)
        except KeyboardInterrupt:
            print(f"\n{YELLOW}Client traffic stopped by user.{RESET}")
            break


if __name__ == "__main__":
    main()
