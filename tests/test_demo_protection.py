import importlib
import sys

from fastapi.testclient import TestClient


def test_unprotected_mode_bypasses_auth(monkeypatch):
    monkeypatch.setenv("ARES_PROTECTION_ENABLED", "0")
    sys.modules.pop("backend.app.main", None)
    main_module = importlib.import_module("backend.app.main")
    client = TestClient(main_module.app)

    response = client.post(
        "/api/v1/secure-endpoint",
        json={"message": "hello"},
        headers={"X-API-Key": "wrong-key"},
    )

    assert response.status_code == 200
