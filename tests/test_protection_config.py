import importlib


def test_protection_is_enabled_by_default(monkeypatch):
    monkeypatch.delenv("ARES_PROTECTION_ENABLED", raising=False)
    module = importlib.import_module("backend.app.protection_config")
    assert module.is_protection_enabled() is True


def test_protection_can_be_disabled(monkeypatch):
    monkeypatch.setenv("ARES_PROTECTION_ENABLED", "0")
    module = importlib.import_module("backend.app.protection_config")
    assert module.is_protection_enabled() is False
