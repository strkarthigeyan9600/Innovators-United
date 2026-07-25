import pytest
from backend.api.auth import validate_api_key
from backend.rate_limiter.token_bucket import TokenBucket
from backend.concurrency.adaptive import AdaptiveConcurrencyControl
from backend.ai.risk_score import evaluate_request_risk
from backend.app.protection_config import config

def test_api_key_validation():
    assert validate_api_key("ares_secure_key_2026") is True
    assert validate_api_key("invalid_key") is False
    assert validate_api_key(None) is False

def test_token_bucket_rate_limiter():
    bucket = TokenBucket(capacity=3.0, refill_rate=0.0) # no refill for testing
    ip = "192.168.1.100"
    
    assert bucket.consume(ip) is True
    assert bucket.consume(ip) is True
    assert bucket.consume(ip) is True
    assert bucket.consume(ip) is False # Bucket exhausted

def test_adaptive_concurrency_control():
    acc = AdaptiveConcurrencyControl(max_concurrency=2)
    assert acc.acquire() is True
    assert acc.acquire() is True
    assert acc.acquire() is False # Limit reached
    acc.release()
    assert acc.acquire() is True

def test_risk_evaluation_client_vs_attacker():
    # Test verified client IP
    client_eval = evaluate_request_risk(config.CLIENT_IP, payload_len=100, is_auth_valid=True)
    assert client_eval["recommended_action"] == "ALLOW"
    assert client_eval["risk_score"] < 0.3

    # Test attacker IP with invalid auth
    attacker_eval = evaluate_request_risk(config.ATTACKER_IP, payload_len=5000, is_auth_valid=False)
    assert attacker_eval["recommended_action"] in ("CHALLENGE", "BLOCK")
    assert attacker_eval["risk_score"] >= 0.7
