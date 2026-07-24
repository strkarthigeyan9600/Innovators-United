from fastapi import FastAPI, Header, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import uvicorn
import sys
import os
import time

# Adjust path so modules can be imported
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from monitoring.prometheus import PrometheusMetrics
from api.auth import API_KEY
from rate_limiter.token_bucket import TokenBucketRateLimiter
from concurrency.adaptive import AdaptiveConcurrencyLimiter
from ai.risk_score import calculate_risk_score
from fastapi import HTTPException
from app.protection_config import is_protection_enabled

app = FastAPI(title="ARES Backend API", description="Autonomous Cyber Defense Pipeline")

# Initialize Prometheus metrics
metrics = PrometheusMetrics(app)

# Initialize Security Components
rate_limiter = TokenBucketRateLimiter(capacity=10, refill_rate=1.0)
concurrency_limiter = AdaptiveConcurrencyLimiter(initial_concurrency=50)

# Serve static files for the dashboard
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app.mount("/dashboard_static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    with open(os.path.join(BASE_DIR, "static", "index.html"), "r") as f:
        return f.read()

@app.get("/api/v1/health")
async def health_check():
    return {"status": "ok", "message": "ARES Backend is running."}

@app.post("/api/v1/secure-endpoint")
async def secure_data(request: Request, api_key: str | None = Header(default=None, alias="X-API-Key")):
    """
    Protected Endpoint
    """
    client_ip = request.client.host

    if not is_protection_enabled():
        body = await request.json()
        return {
            "status": "success",
            "mode": "unprotected",
            "data_received": body,
            "security_analysis": {"risk_score": 0, "recommended_action": "ALLOW"},
        }

    if not api_key or api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API Key")

    # 1. Rate Limiting (Layer 4)
    if not await rate_limiter.is_allowed(client_ip):
        metrics.threat_blocks.labels(layer="Rate Control", reason="Rate Limit Exceeded").inc()
        raise HTTPException(status_code=429, detail="Too Many Requests")

    # 2. Concurrency Limiting (Layer 6)
    if not concurrency_limiter.acquire():
        metrics.threat_blocks.labels(layer="Load Protection", reason="Concurrency Limit Exceeded").inc()
        raise HTTPException(status_code=503, detail="Server overloaded, please try again later")

    try:
        start_time = time.time()
        body = await request.json()

        # 3. AI Threat Detection (Layer 7)
        req_metrics = {
            "req_rate": 5,
            "payload_size": len(str(body)),
            "error_rate": 0.0,
            "unique_ips": 1,
            "avg_latency": 0.02,
        }

        risk = calculate_risk_score(client_ip, req_metrics)
        if risk["recommended_action"] == "BLOCK":
            metrics.threat_blocks.labels(layer="AI Threat Detection", reason="High Risk Score").inc()
            raise HTTPException(status_code=403, detail=f"Request blocked by AI. Risk Score: {risk['risk_score']}")

        process_time = time.time() - start_time
        concurrency_limiter.release(process_time)

        return {
            "status": "success",
            "mode": "protected",
            "data_received": body,
            "security_analysis": risk,
        }

    except Exception as e:
        concurrency_limiter.release(0.0)
        raise e

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
