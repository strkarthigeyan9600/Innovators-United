import requests
import time
import argparse
import sys

# Default configuration
DEFAULT_PORT = 8000
API_KEY = "ares_secure_key_2026"

def run_client(server_ip: str, port: int):
    url = f"http://{server_ip}:{port}/api/v1/secure-endpoint"
    headers = {"X-API-Key": API_KEY}
    
    print(f"[*] Starting Legitimate Client")
    print(f"[*] Target Server: {url}")
    print("[*] Press Ctrl+C to stop sending data...\n")
    
    request_count = 1
    
    try:
        while True:
            # Simulate legitimate telemetry or heartbeat data
            payload = {
                "client_id": "laptop_alpha_1",
                "status": "online",
                "request_id": request_count,
                "timestamp": time.time()
            }
            
            print(f"[Req #{request_count}] Sending heartbeat to server...")
            try:
                response = requests.post(url, headers=headers, json=payload, timeout=5)
                
                if response.status_code == 200:
                    print(f"  -> Success! Server acknowledged.")
                elif response.status_code == 429:
                    print(f"  -> Rate Limited (429)! The server is throttling requests.")
                elif response.status_code == 503:
                    print(f"  -> Server Overloaded (503)! Adaptive concurrency kicked in.")
                elif response.status_code == 403:
                    print(f"  -> Access Denied (403)! Invalid API Key or blocked by AI.")
                else:
                    print(f"  -> Unexpected response: {response.status_code} - {response.text}")
                    
            except requests.exceptions.ConnectionError:
                print(f"  -> Connection Error: Unable to reach {url}. Is the Raspberry Pi online?")
            except requests.exceptions.Timeout:
                print(f"  -> Timeout: Server took too long to respond.")
                
            request_count += 1
            
            # Sleep for 2 seconds to simulate normal, well-behaved traffic
            time.sleep(2)
            
    except KeyboardInterrupt:
        print("\n[*] Client stopped by user.")
        sys.exit(0)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Legitimate Client for ARES Backend")
    parser.add_argument("--ip", type=str, required=True, help="The IP address of the Raspberry Pi server (e.g., 192.168.1.50)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="The port of the server (default: 8000)")
    
    args = parser.parse_args()
    
    run_client(args.ip, args.port)
