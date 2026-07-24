import os
import requests
import time

SERVER_URL = os.getenv("ARES_SERVER_URL", "http://127.0.0.1:8000/api/v1/secure-endpoint")
API_KEY = os.getenv("ARES_API_KEY", "ares_secure_key_2026")


def send_once(label, payload=None, key=None):
    headers = {"X-API-Key": key or API_KEY}
    data = payload or {"message": f"hello from {label}"}
    try:
        response = requests.post(SERVER_URL, headers=headers, json=data, timeout=5)
        print(f"[{label}] status={response.status_code} body={response.text}")
        return response.status_code
    except Exception as exc:
        print(f"[{label}] connection error: {exc}")
        return None


def main():
    print("Client demo: sending a normal request")
    send_once("client-normal")
    time.sleep(1)
    print("Client demo: sending an invalid-auth request")
    send_once("client-badauth", key="wrong-key")


if __name__ == "__main__":
    main()
