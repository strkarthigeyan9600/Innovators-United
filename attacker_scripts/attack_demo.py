#!/usr/bin/env python3
"""
ARES Attacker Demonstration Suite
Execute from the Attacker System against the Raspberry Pi server.
"""

import os
import sys
import time
import requests
import json
from concurrent.futures import ThreadPoolExecutor

SERVER_URL = os.getenv("ARES_SERVER_URL", "http://127.0.0.1:8000/api/v1/secure-endpoint")
API_KEY = os.getenv("ARES_API_KEY", "ares_secure_key_2026")

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def print_banner():
    print(f"\n{RED}{BOLD}========================================================================={RESET}")
    print(f"{RED}{BOLD}               ⚡ ARES LIVE ATTACKER DEMONSTRATION SUITE ⚡               {RESET}")
    print(f"{CYAN} Target Gateway: {SERVER_URL}{RESET}")
    print(f"{RED}{BOLD}========================================================================={RESET}\n")


def send_attack(index, attack_type, payload, headers=None):
    if headers is None:
        headers = {"X-API-Key": API_KEY, "User-Agent": f"ARES-Attacker-Botnet/{index}"}

    try:
        start = time.time()
        response = requests.post(SERVER_URL, headers=headers, json=payload, timeout=5)
        latency = (time.time() - start) * 1000

        if response.status_code == 200:
            data = response.json()
            risk = data.get("security_analysis", {}).get("risk_score", 0)
            action = data.get("security_analysis", {}).get("policy_decision", {}).get("action", "ALLOW")
            print(f"  [{index:02d}] {GREEN}HTTP 200{RESET} | Action: {YELLOW}{action:<10}{RESET} | Risk Score: {risk:.1f} | Latency: {latency:.1f}ms")
        elif response.status_code == 429:
            print(f"  [{index:02d}] {YELLOW}HTTP 429 TOO MANY REQUESTS{RESET} | {RED}Blocked by Rate Control / Adaptive Concurrency{RESET}")
        elif response.status_code == 403:
            print(f"  [{index:02d}] {RED}HTTP 403 FORBIDDEN{RESET} | {RED}{BOLD}BLOCKED BY ARES DISTRIBUTED AI THREAT INTELLIGENCE{RESET}")
        else:
            print(f"  [{index:02d}] Status {response.status_code} | {response.text[:80]}")
    except Exception as exc:
        print(f"  [{index:02d}] {RED}Connection Error: {exc}{RESET}")


def run_credential_stuffing():
    print(f"\n{YELLOW}{BOLD}▶ VECTOR 1: Credential Stuffing & Auth Abuse Attack{RESET}")
    print(f"{CYAN}Simulating automated login attempts with credential patterns...{RESET}\n")
    for i in range(1, 8):
        payload = {
            "action": "login",
            "username": f"admin_user_{i}",
            "password": f"compromised_pass_{i}",
            "auth_token": "invalid_jwt_signature"
        }
        headers = {
            "X-API-Key": "invalid_api_key_sample" if i % 2 == 0 else API_KEY,
            "User-Agent": "Mozilla/5.0 (Hydra-Credential-Bot)",
            "X-Country": "RU",
            "X-ASN": "AS12345"
        }
        send_attack(i, "Credential Stuffing", payload, headers=headers)
        time.sleep(0.15)


def run_rate_limit_burst():
    print(f"\n{YELLOW}{BOLD}▶ VECTOR 2: High-Volume Botnet Burst Attack{RESET}")
    print(f"{CYAN}Launching concurrent request flood to exceed Token Bucket capacity...{RESET}\n")
    with ThreadPoolExecutor(max_workers=10) as executor:
        for i in range(1, 16):
            payload = {"message": f"burst_attack_wave_{i}", "data_hash": "deadbeef" * 10}
            headers = {"X-API-Key": API_KEY, "User-Agent": f"Botnet-Node-{i}"}
            executor.submit(send_attack, i, "Rate Limit Burst", payload, headers)
            time.sleep(0.02)


def run_payload_fuzzing():
    print(f"\n{YELLOW}{BOLD}▶ VECTOR 3: Payload Fuzzing & Anomaly Injection Attack{RESET}")
    print(f"{CYAN}Sending oversized, anomalous payload vectors to trigger concept drift...{RESET}\n")
    for i in range(1, 6):
        payload = {
            "fuzz_vector": "SELECT * FROM users WHERE 1=1; -- " + ("X" * 1500),
            "nested_data": {"buffer_overflow_test": "A" * 3000},
            "attack_type": "payload_fuzzing"
        }
        headers = {"X-API-Key": API_KEY, "User-Agent": "FuzzBot/2.0 (Payload-Anomaly)"}
        send_attack(i, "Payload Fuzzing", payload, headers=headers)
        time.sleep(0.2)


def main():
    print_banner()

    if len(sys.argv) > 1 and sys.argv[1] == "--auto":
        run_credential_stuffing()
        time.sleep(1)
        run_rate_limit_burst()
        time.sleep(1)
        run_payload_fuzzing()
        print(f"\n{GREEN}{BOLD}✔ Demonstration Attack Suite Completed.{RESET}")
        print(f"{CYAN}Check the live dashboard on the Raspberry Pi server to observe threat metrics & campaigns!{RESET}\n")
        return

    while True:
        print(f"{BOLD}Select Attack Scenario to Execute for Jury:{RESET}")
        print("  1. Credential Stuffing & Auth Abuse Attack (Vector 1)")
        print("  2. High-Volume Botnet Burst Attack (Vector 2)")
        print("  3. Payload Fuzzing & Anomaly Injection (Vector 3)")
        print("  4. Execute Full Multi-Vector Attack Campaign (All Vectors)")
        print("  5. Exit Suite")
        choice = input(f"\n{CYAN}Enter choice (1-5): {RESET}").strip()

        if choice == "1":
            run_credential_stuffing()
        elif choice == "2":
            run_rate_limit_burst()
        elif choice == "3":
            run_payload_fuzzing()
        elif choice == "4":
            run_credential_stuffing()
            time.sleep(1)
            run_rate_limit_burst()
            time.sleep(1)
            run_payload_fuzzing()
            print(f"\n{GREEN}{BOLD}✔ Full Attack Campaign Executed! Check Raspberry Pi Dashboard.{RESET}\n")
        elif choice == "5":
            print("Exiting attacker suite.")
            break
        else:
            print("Invalid choice. Try again.\n")


if __name__ == "__main__":
    main()
