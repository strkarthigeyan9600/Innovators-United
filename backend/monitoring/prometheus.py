from prometheus_client import Counter, Histogram, generate_latest
from fastapi import FastAPI
from fastapi.responses import Response
import time

class PrometheusMetrics:
    def __init__(self, app: FastAPI):
        self.app = app
        
        # Define Metrics
        self.request_count = Counter(
            'ares_requests_total', 'Total number of requests',
            ['method', 'endpoint', 'http_status']
        )
        self.request_latency = Histogram(
            'ares_request_latency_seconds', 'Request latency in seconds',
            ['endpoint']
        )
        self.threat_blocks = Counter(
            'ares_threat_blocks_total', 'Total requests blocked by ARES layers',
            ['layer', 'reason']
        )
        
        # Setup middleware for tracking requests
        @app.middleware("http")
        async def monitor_requests(request, call_next):
            start_time = time.time()
            response = await call_next(request)
            process_time = time.time() - start_time
            
            # Record metrics
            self.request_count.labels(
                method=request.method,
                endpoint=request.url.path,
                http_status=response.status_code
            ).inc()
            
            self.request_latency.labels(
                endpoint=request.url.path
            ).observe(process_time)
            
            return response
            
        # Setup metrics endpoint
        @app.get("/metrics")
        async def get_metrics():
            return Response(
                content=generate_latest(),
                media_type="text/plain"
            )
