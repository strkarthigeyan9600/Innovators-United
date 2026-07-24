import os
import importlib
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
backend_dir = os.path.join(BASE_DIR, "backend")
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from fastapi.testclient import TestClient


def test_distributed_analytics_and_health(monkeypatch):
    monkeypatch.setenv("ARES_PROTECTION_ENABLED", "1")
    monkeypatch.setenv("ARES_INTELLIGENCE_DB", ":memory:")
    import ares.intelligence.engine as ie
    ie._ENGINE = None
    sys.modules.pop("backend.app.main", None)
    sys.modules.pop("ares.intelligence.engine", None)
    sys.modules.pop("ares", None)
    main_module = importlib.import_module("backend.app.main")
    client = TestClient(main_module.app)

    response = client.post(
        "/api/v1/secure-endpoint",
        json={"message": "hello distributed world"},
        headers={"X-API-Key": "ares_secure_key_2026", "User-Agent": "pytest-client"},
    )

    assert response.status_code == 200, f"Expected 200, got {response.status_code}: {response.json()}"
    payload = response.json()
    assert payload["security_analysis"]["policy_decision"]["action"] in {"ALLOW", "CHALLENGE", "CAPTCHA", "ISOLATE"}

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    analytics = client.get("/api/v1/analytics")
    assert analytics.status_code == 200
    data = analytics.json()
    assert "global_attack_map" in data
    assert "graph" in data

    campaigns = client.get("/api/v1/campaigns")
    assert campaigns.status_code == 200
    assert "recent_campaigns" in campaigns.json()
