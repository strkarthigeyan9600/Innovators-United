from fastapi import FastAPI, Header, Request, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import uvicorn
import sys
import os
import time
import json
from typing import Any

# Adjust path so modules can be imported
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from monitoring.prometheus import PrometheusMetrics
from api.auth import API_KEY
from rate_limiter.token_bucket import TokenBucketRateLimiter
from concurrency.adaptive import AdaptiveConcurrencyLimiter
from app.protection_config import is_protection_enabled
from ares import create_engine
from ares.api import create_router
from ares.intelligence.engine import RequestContext

app = FastAPI(title="ARES Backend API", description="Autonomous Cyber Defense Pipeline")

# Initialize Prometheus metrics
metrics = PrometheusMetrics(app)

engine = create_engine()
app.include_router(create_router(engine), prefix="/api/v1")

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

def _get_header_value(request: Request, name: str, default: str = "unknown") -> str:
    return request.headers.get(name, default)


async def _read_json_body(request: Request) -> tuple[dict[str, Any], bytes]:
    raw = await request.body()
    if not raw:
        return {}, raw
    try:
        return json.loads(raw.decode("utf-8")), raw
    except Exception:
        return {"raw_body": raw.decode("utf-8", errors="replace")}, raw

@app.post("/api/v1/secure-endpoint")
async def secure_data(request: Request, api_key: str | None = Header(default=None, alias="X-API-Key")):
    """
    Protected Endpoint
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    body, raw_body = await _read_json_body(request)
    user_agent = _get_header_value(request, "user-agent", "unknown")
    jwt_subject = _get_header_value(request, "x-jwt-subject", "unknown")
    country = _get_header_value(request, "x-country", "unknown")
    autonomous_system = _get_header_value(request, "x-asn", "unknown")
    api_key_id = "valid" if api_key and api_key == API_KEY else "invalid"

    if not is_protection_enabled():
        context = RequestContext(
            client_ip=client_ip,
            endpoint=str(request.url.path),
            method=request.method,
            user_agent=user_agent,
            api_key_id=api_key_id,
            jwt_subject=jwt_subject,
            country=country,
            autonomous_system=autonomous_system,
            payload=body,
            request_size=len(raw_body),
            node_id=engine.settings.node_id,
            headers={key: value for key, value in request.headers.items()},
        )
        await engine.process_request(context)
        return {
            "status": "success",
            "mode": "unprotected",
            "data_received": body,
            "security_analysis": {"risk_score": 0, "recommended_action": "ALLOW", "distributed_mode": True},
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

    start_time = time.time()
    try:
        context = RequestContext(
            client_ip=client_ip,
            endpoint=str(request.url.path),
            method=request.method,
            user_agent=user_agent,
            api_key_id=api_key_id,
            jwt_subject=jwt_subject,
            country=country,
            autonomous_system=autonomous_system,
            payload=body,
            request_size=len(raw_body),
            node_id=engine.settings.node_id,
            headers={key: value for key, value in request.headers.items()},
        )
        analysis = await engine.process_request(context)
        risk = analysis["model_assessment"]
        policy = analysis["policy_decision"]

        if policy["action"] in {"PERMANENT_BLOCK", "TEMPORARY_BLOCK"}:
            metrics.threat_blocks.labels(layer="Distributed Threat Intelligence", reason=policy["reason"]).inc()
            raise HTTPException(status_code=403 if policy["action"] == "PERMANENT_BLOCK" else 429, detail=policy["reason"])
        if policy["action"] in {"CAPTCHA", "CHALLENGE", "ISOLATE"}:
            metrics.threat_blocks.labels(layer="Distributed Threat Intelligence", reason=policy["action"]).inc()

        return {
            "status": "success",
            "mode": "protected",
            "data_received": body,
            "security_analysis": {
                **risk,
                "policy_decision": policy,
                "autonomous_response": analysis["autonomous_response"],
                "campaign": analysis["campaign"],
                "federated_packet": analysis["federated_packet"],
            },
        }

    finally:
        concurrency_limiter.release(time.time() - start_time)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
