import requests
import time
import threading

URL = "http://127.0.0.1:8000/api/v1/secure-endpoint"
API_KEY = "ares_secure_key_2026"

def make_request(name, key=API_KEY, data=None):
    headers = {"X-API-Key": key}
    payload = data or {"message": "Hello ARES"}
    
    print(f"[{name}] Sending request...")
    try:
        resp = requests.post(URL, headers=headers, json=payload)
        print(f"[{name}] Response ({resp.status_code}): {resp.text}")
    except requests.exceptions.ConnectionError:
        print(f"[{name}] Failed to connect. Is the server running?")

if __name__ == "__main__":
    print("--- 1. Testing Normal Request ---")
    make_request("Valid", API_KEY)
    time.sleep(1)
    
    print("\n--- 2. Testing Authentication Failure (Layer 3) ---")
    make_request("BadAuth", "wrong_key")
    time.sleep(1)
    
    print("\n--- 3. Testing AI Threat Detection (Layer 7) ---")
    # Our mock AI logic is triggered based on the feature vector.
    # We simulate an anomalous request with a large payload.
    large_data = {"data": "A" * 5000}
    make_request("AITrigger", API_KEY, data=large_data)
    time.sleep(1)
    
    print("\n--- 4. Testing Rate Limiter & Concurrency (Layer 4 & 6) ---")
    print("Sending a burst of 15 rapid requests (Token bucket capacity is 10)...")
    threads = []
    for i in range(15):
        t = threading.Thread(target=make_request, args=(f"Burst-{i}", API_KEY))
        threads.append(t)
        t.start()
        
    for t in threads:
        t.join()
        
    print("\nDone testing. Check the dashboard at http://127.0.0.1:8000 to see the telemetry.")
