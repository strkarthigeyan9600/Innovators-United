from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import uvicorn
import sys
import os

# Adjust path so modules can be imported
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from monitoring.prometheus import PrometheusMetrics

app = FastAPI(title="ARES Backend API", description="Autonomous Cyber Defense Pipeline")

# Initialize Prometheus metrics
metrics = PrometheusMetrics(app)

# Serve static files for the dashboard
app.mount("/dashboard_static", StaticFiles(directory="static"), name="static")

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    with open("static/index.html", "r") as f:
        return f.read()

@app.get("/api/v1/health")
async def health_check():
    return {"status": "ok", "message": "ARES Backend is running."}

@app.post("/api/v1/secure-endpoint")
async def secure_data(request: Request):
    """
    This endpoint will be protected by the 8-layer architecture.
    """
    body = await request.json()
    return {"status": "success", "data_received": body}

if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
