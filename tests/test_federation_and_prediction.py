import os
import sys
import importlib
import pytest
from fastapi.testclient import TestClient

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
backend_dir = os.path.join(BASE_DIR, "backend")
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)


def test_federation_prediction_and_graph(monkeypatch):
    monkeypatch.setenv("ARES_PROTECTION_ENABLED", "1")
    monkeypatch.setenv("ARES_INTELLIGENCE_DB", ":memory:")
    
    import ares.intelligence.engine as ie
    ie._ENGINE = None
    sys.modules.pop("backend.app.main", None)
    sys.modules.pop("ares.intelligence.engine", None)
    sys.modules.pop("ares", None)

    main_module = importlib.import_module("backend.app.main")
    client = TestClient(main_module.app)

    # 1. Test Threat Prediction Endpoint
    predict_res = client.get("/api/v1/threat/predict")
    assert predict_res.status_code == 200
    predict_data = predict_res.json()
    assert "predicted_severity" in predict_data
    assert "target_endpoint" in predict_data

    # 2. Send requests to generate events
    for i in range(5):
        resp = client.post(
            "/api/v1/secure-endpoint",
            json={"attack_vector": "login_test", "attempt": i},
            headers={"X-API-Key": "ares_secure_key_2026", "User-Agent": f"test-bot-{i}"},
        )
        assert resp.status_code in {200, 429, 403}

    # 3. Test Graph Querying & Cypher Export
    graph_res = client.get("/api/v1/graph/query?cypher=true")
    assert graph_res.status_code == 200
    graph_data = graph_res.json()
    assert "summary" in graph_data
    assert "cypher_export" in graph_data
    assert len(graph_data["cypher_export"]) > 0

    # 4. Test Intelligence Sharing Packet
    share_res = client.post("/api/v1/intelligence/share")
    assert share_res.status_code == 200
    packet = share_res.json()
    assert "node_id" in packet
    assert "signature" in packet
    assert "model_update" in packet

    # 5. Test Remote Model Aggregation Ingestion
    update_res = client.post("/api/v1/model/update", json={"packet": packet})
    assert update_res.status_code == 200
    assert update_res.json()["accepted"] is True

    # 6. Test Dynamic Policy Update
    policy_res = client.post(
        "/api/v1/policy/update",
        json={"challenge_threshold": 50.0, "temporary_block_threshold": 68.0},
    )
    assert policy_res.status_code == 200
    assert policy_res.json()["profile"]["challenge_threshold"] == 50.0
