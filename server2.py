import os
import sys
import time
import threading
from collections import deque
from fastapi import FastAPI, Request, Response, HTTPException, Header
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLOR_ENABLED = True
except ImportError:
    COLOR_ENABLED = False

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

class ProtectionConfig:
    PROTECTION_ENABLED: bool = os.getenv("ARES_PROTECTION_ENABLED", "1").lower() in ("1", "true", "yes")
    SERVER_IP: str = os.getenv("ARES_SERVER_IP", "10.145.132.126")
    ATTACKER_IP: str = os.getenv("ARES_ATTACKER_IP", "10.145.132.237")
    CLIENT_IP: str = os.getenv("ARES_CLIENT_IP", "10.145.132.17")
    SERVER_PORT: int = int(os.getenv("ARES_SERVER_PORT", "8000"))
    API_KEY: str = os.getenv("ARES_API_KEY", "ares_secure_key_2026")
    BUCKET_CAPACITY: float = float(os.getenv("ARES_BUCKET_CAPACITY", "10.0"))
    REFILL_RATE: float = float(os.getenv("ARES_REFILL_RATE", "2.0"))
    MAX_CONCURRENCY: int = int(os.getenv("ARES_MAX_CONCURRENCY", "15"))
    RISK_CHALLENGE_THRESHOLD: float = float(os.getenv("ARES_RISK_CHALLENGE", "0.45"))
    RISK_BLOCK_THRESHOLD: float = float(os.getenv("ARES_RISK_BLOCK", "0.75"))

config = ProtectionConfig()

class TokenBucket:
    def __init__(self, capacity: float, refill_rate: float):
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.buckets = {}

    def consume(self, ip: str, tokens_needed: float = 1.0) -> bool:
        now = time.time()
        bucket = self.buckets.get(ip)
        if bucket is None:
            bucket = {"tokens": self.capacity, "last_updated": now}
            self.buckets[ip] = bucket

        elapsed = now - bucket["last_updated"]
        bucket["tokens"] = min(self.capacity, bucket["tokens"] + elapsed * self.refill_rate)
        bucket["last_updated"] = now

        if bucket["tokens"] >= tokens_needed:
            bucket["tokens"] -= tokens_needed
            return True
        return False

class AdaptiveConcurrencyControl:
    def __init__(self, max_concurrency: int = 15):
        self.max_concurrency = max_concurrency
        self.current_concurrency = 0
        self._lock = threading.Lock()

    def acquire(self) -> bool:
        with self._lock:
            if self.current_concurrency < self.max_concurrency:
                self.current_concurrency += 1
                return True
            return False

    def release(self):
        with self._lock:
            if self.current_concurrency > 0:
                self.current_concurrency -= 1

token_bucket = TokenBucket(capacity=config.BUCKET_CAPACITY, refill_rate=config.REFILL_RATE)
concurrency_control = AdaptiveConcurrencyControl(max_concurrency=config.MAX_CONCURRENCY)

class ThreatAnomalyDetector:
    def __init__(self):
        self.model = None
        self.is_trained = False
        self._initialize_and_train()

    def _initialize_and_train(self):
        if not SKLEARN_AVAILABLE:
            return
        try:
            np.random.seed(42)
            rates = np.random.uniform(0.5, 3.0, 200)
            sizes = np.random.uniform(50, 600, 200)
            auth_fails = np.zeros(200)
            intervals = np.random.uniform(300, 2000, 200)
            normal_samples = np.column_stack([rates, sizes, auth_fails, intervals])

            self.model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
            self.model.fit(normal_samples)
            self.is_trained = True
        except Exception:
            self.is_trained = False

    def predict_anomaly_score(self, features: list) -> float:
        if not self.is_trained or not SKLEARN_AVAILABLE:
            rate, size, auth_fails, interval = features
            score = 0.0
            if auth_fails > 0: score += 0.45 * auth_fails
            if rate > 5.0: score += 0.35 * (rate / 10.0)
            if size > 5000: score += 0.2
            if interval < 100: score += 0.25
            return min(1.0, score)

        feature_vector = np.array([features])
        raw_score = self.model.decision_function(feature_vector)[0]
        normalized_score = 1.0 - ((raw_score + 0.5) / 1.0)
        return float(np.clip(normalized_score, 0.0, 1.0))

anomaly_detector = ThreatAnomalyDetector()
ip_history = {}

def evaluate_request_risk(client_ip: str, payload_len: int, is_auth_valid: bool) -> dict:
    now = time.time()
    hist = ip_history.get(client_ip)
    if hist is None:
        hist = {"last_seen": now, "auth_failures": 0, "req_count_window": 0, "window_start": now}
        ip_history[client_ip] = hist

    if now - hist["window_start"] > 5.0:
        hist["req_count_window"] = 0
        hist["window_start"] = now

    hist["req_count_window"] += 1
    interval_ms = (now - hist["last_seen"]) * 1000.0 if hist["last_seen"] > 0 else 1000.0
    hist["last_seen"] = now

    if not is_auth_valid:
        hist["auth_failures"] += 1
    else:
        hist["auth_failures"] = max(0, hist["auth_failures"] - 1)

    req_rate = hist["req_count_window"] / 5.0
    features = [req_rate, payload_len, hist["auth_failures"], interval_ms]
    ml_anomaly_score = anomaly_detector.predict_anomaly_score(features)

    factors = []
    risk_score = ml_anomaly_score

    is_known_attacker = (client_ip == config.ATTACKER_IP)
    is_known_client = (client_ip == config.CLIENT_IP)

    if is_known_attacker:
        risk_score = max(risk_score, 0.85)
        factors.append(f"Source IP ({client_ip}) matches known ATTACKER node signature")

    if is_known_client:
        risk_score = min(risk_score, 0.15)
        factors.append(f"Source IP ({client_ip}) matches verified CLIENT node signature")

    if not is_auth_valid:
        risk_score = min(1.0, risk_score + 0.40)
        factors.append(f"Invalid API Key header (Auth Failures: {hist['auth_failures']})")

    if req_rate > 3.0:
        risk_score = min(1.0, risk_score + 0.30)
        factors.append(f"High request rate burst detected ({req_rate:.1f} req/s)")

    if payload_len > 2000:
        risk_score = min(1.0, risk_score + 0.20)
        factors.append(f"Oversized request payload ({payload_len} bytes)")

    if risk_score >= config.RISK_BLOCK_THRESHOLD:
        action = "BLOCK"
    elif risk_score >= config.RISK_CHALLENGE_THRESHOLD:
        action = "CHALLENGE"
    else:
        action = "ALLOW"

    return {
        "client_ip": client_ip,
        "risk_score": round(risk_score, 3),
        "ml_anomaly_score": round(ml_anomaly_score, 3),
        "factors": factors,
        "recommended_action": action,
        "is_attacker": is_known_attacker,
        "is_client": is_known_client
    }

LIVE_TELEMETRY_BUFFER = deque(maxlen=50)
SUMMARY_STATS = {
    "total_requests": 0,
    "allowed": 0,
    "challenged": 0,
    "blocked": 0,
    "attacker_hits": 0,
    "client_hits": 0
}

def record_telemetry_event(client_ip: str, endpoint: str, status_code: int, decision: str, risk_score: float, factors: list, latency_ms: float):
    now_str = time.strftime("%H:%M:%S")
    SUMMARY_STATS["total_requests"] += 1
    if decision == "ALLOW": SUMMARY_STATS["allowed"] += 1
    elif decision == "CHALLENGE": SUMMARY_STATS["challenged"] += 1
    else: SUMMARY_STATS["blocked"] += 1

    if client_ip == config.ATTACKER_IP: SUMMARY_STATS["attacker_hits"] += 1
    elif client_ip == config.CLIENT_IP: SUMMARY_STATS["client_hits"] += 1

    LIVE_TELEMETRY_BUFFER.appendleft({
        "timestamp": now_str,
        "client_ip": client_ip,
        "endpoint": endpoint,
        "status_code": status_code,
        "decision": decision,
        "risk_score": risk_score,
        "factors": factors,
        "latency_ms": round(latency_ms, 2)
    })

app = FastAPI(title="ARES Security Layer", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    static_file_path = os.path.join(os.path.dirname(__file__), "backend", "static", "index.html")
    if not os.path.exists(static_file_path):
        static_file_path = os.path.join(os.path.dirname(__file__), "..", "backend", "static", "index.html")
    if os.path.exists(static_file_path):
        with open(static_file_path, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h1>ARES Security Layer Running</h1>")

@app.get("/api/v1/health")
async def health_check():
    return {"status": "ok", "message": "ARES Backend is running.", "protection_enabled": config.PROTECTION_ENABLED}

@app.get("/api/v1/metrics/live")
async def live_telemetry():
    return {"protection_enabled": config.PROTECTION_ENABLED, "stats": SUMMARY_STATS, "events": list(LIVE_TELEMETRY_BUFFER)}

@app.post("/api/v1/secure-endpoint")
async def secure_endpoint(request: Request, x_api_key: str = Header(None)):
    start_time = time.time()
    client_ip = request.client.host if request.client else "127.0.0.1"

    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        client_ip = forwarded_for.split(",")[0].strip()

    body_bytes = await request.body()
    payload_len = len(body_bytes)
    try:
        json_payload = await request.json() if payload_len > 0 else {}
    except Exception:
        json_payload = {}

    if not config.PROTECTION_ENABLED:
        elapsed_ms = (time.time() - start_time) * 1000.0
        record_telemetry_event(client_ip, "/api/v1/secure-endpoint", 200, "ALLOW", 0.0, ["Protection Disabled"], elapsed_ms)
        return {"status": "success", "mode": "unprotected", "data_received": json_payload}

    is_auth_valid = (x_api_key == config.API_KEY)
    token_allowed = token_bucket.consume(client_ip, 1.0)
    concurrency_acquired = concurrency_control.acquire()

    risk_eval = evaluate_request_risk(client_ip, payload_len, is_auth_valid)
    risk_score = risk_eval["risk_score"]
    action = risk_eval["recommended_action"]
    factors = risk_eval["factors"]

    if not token_allowed:
        factors.append("Token Bucket rate limit exhausted (429 Too Many Requests)")
        action = "BLOCK"

    if not concurrency_acquired:
        factors.append("Adaptive Concurrency threshold reached (503 Service Unavailable)")
        action = "BLOCK"

    elapsed_ms = (time.time() - start_time) * 1000.0

    if not is_auth_valid and action == "ALLOW":
        action = "BLOCK"

    if not concurrency_acquired:
        concurrency_control.release()
        record_telemetry_event(client_ip, "/api/v1/secure-endpoint", 503, "BLOCK", risk_score, factors, elapsed_ms)
        print(f"\033[91m[🚨 ATTACK WARNING] OVERLOAD / SUSPECTED ATTACKER IP: {client_ip} | Status: 503 | Factors: {factors}\033[0m")
        raise HTTPException(status_code=503, detail="Concurrency Threshold Exceeded")

    if not token_allowed:
        concurrency_control.release()
        record_telemetry_event(client_ip, "/api/v1/secure-endpoint", 429, "BLOCK", risk_score, factors, elapsed_ms)
        print(f"\033[91m[🚨 ATTACK WARNING] RATE LIMIT EXHAUSTED / SUSPECTED ATTACKER IP: {client_ip} | Status: 429 | Factors: {factors}\033[0m")
        raise HTTPException(status_code=429, detail="Too Many Requests")

    if not is_auth_valid:
        concurrency_control.release()
        record_telemetry_event(client_ip, "/api/v1/secure-endpoint", 403, "BLOCK", risk_score, factors, elapsed_ms)
        print(f"\033[91m[🚨 ATTACK WARNING] INVALID AUTH / SUSPECTED ATTACKER IP: {client_ip} | Status: 403 | Factors: {factors}\033[0m")
        raise HTTPException(status_code=403, detail="Invalid API Key")

    if action == "BLOCK":
        concurrency_control.release()
        record_telemetry_event(client_ip, "/api/v1/secure-endpoint", 403, "BLOCK", risk_score, factors, elapsed_ms)
        print(f"\033[91m[🚨 ATTACK WARNING] AI POLICY BLOCK / SUSPECTED ATTACKER IP: {client_ip} | Status: 403 | Factors: {factors}\033[0m")
        raise HTTPException(status_code=403, detail="Blocked by AI Risk Security Policy")

    concurrency_control.release()
    record_telemetry_event(client_ip, "/api/v1/secure-endpoint", 200, action, risk_score, factors, elapsed_ms)

    if client_ip == config.ATTACKER_IP or action == "BLOCK":
        print(f"\033[91m[🚨 ATTACK WARNING] SUSPECTED ATTACKER IP: {client_ip} | Risk: {risk_score} | Action: {action} | Factors: {factors}\033[0m")
    elif client_ip == config.CLIENT_IP:
        print(f"\033[92m[✅ LEGITIMATE CLIENT] VERIFIED CLIENT IP: {client_ip} | Risk: {risk_score} | Action: ALLOWED | Status: 200 OK\033[0m")
    else:
        print(f"\033[96m[ℹ️ INGRESS REQUEST] IP: {client_ip} | Risk: {risk_score} | Action: {action}\033[0m")

    return {
        "status": "success",
        "mode": "protected",
        "data_received": json_payload,
        "security_analysis": {
            "client_ip": client_ip,
            "risk_score": risk_score,
            "factors": factors,
            "recommended_action": action
        }
    }

# Configure UTF-8 encoding for Windows stdout
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

def print_banner():
    banner = """
  +--------------------------------------------------+
  |                   A R E S                        |
  | Autonomous Risk Evaluation & Security System     |
  |--------------------------------------------------|
  | Server Node (Pi)   : 10.145.132.126 (0.0.0.0:8000)|
  | Legitimate Client  : 10.145.132.17                 |
  | Attacker Node      : 10.145.132.237                |
  | Web Dashboard      : http://localhost:8000         |
  +--------------------------------------------------+
    """
    if COLOR_ENABLED:
        print(Fore.CYAN + banner + Style.RESET_ALL)
    else:
        print(banner)

if __name__ == "__main__":
    print_banner()
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
