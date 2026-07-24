import os
import requests
import threading
import time

SERVER_URL = os.getenv("ARES_SERVER_URL", "http://127.0.0.1:8000/api/v1/secure-endpoint")
API_KEY = os.getenv("ARES_API_KEY", "ares_secure_key_2026")


def flood():
    for index in range(15):
        try:
            response = requests.post(
                SERVER_URL,
                headers={"X-API-Key": API_KEY},
                json={"message": f"attack-{index}", "payload": "A" * 2000},
                timeout=2,
            )
            print(f"attack[{index}] status={response.status_code} body={response.text}")
        except Exception as exc:
            print(f"attack[{index}] error={exc}")
        time.sleep(0.1)


def main():
    print("Attacker demo: launching burst traffic")
    threads = [threading.Thread(target=flood) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
