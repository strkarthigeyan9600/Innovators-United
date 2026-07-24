from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any
import json


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def compact_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def sha256_hex(payload: str) -> str:
    return sha256(payload.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class ThreatEvent:
    node_id: str
    client_ip: str
    endpoint: str
    method: str
    user_agent: str
    ja4: str
    payload_hash: str
    behavior_signature: str
    request_size: int
    risk_score: float
    confidence: float
    attack_type: str
    mitre_tags: list[str] = field(default_factory=list)
    country: str = "unknown"
    autonomous_system: str = "unknown"
    jwt_subject: str = "unknown"
    api_key_id: str = "unknown"
    timestamp: datetime = field(default_factory=utcnow)
    features: dict[str, float] = field(default_factory=dict)
    decision: str = "ALLOW"
    reason: str = "normal"
    campaign_id: str | None = None

    def fingerprint(self) -> str:
        parts = [self.client_ip, self.ja4, self.payload_hash, self.behavior_signature, self.endpoint, self.attack_type]
        return sha256_hex(compact_json(parts))

    def indicator_key(self) -> str:
        return sha256_hex(compact_json({"ip": self.client_ip, "ja4": self.ja4, "payload": self.payload_hash, "endpoint": self.endpoint}))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data


@dataclass(slots=True)
class ReputationRecord:
    entity_type: str
    entity_id: str
    score: float
    confidence: float
    last_updated: datetime = field(default_factory=utcnow)
    evidence_count: int = 0
    source: str = "local"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["last_updated"] = self.last_updated.isoformat()
        return data


@dataclass(slots=True)
class PolicyDecision:
    action: str
    reason: str
    confidence: float
    throttle_multiplier: float = 1.0
    block_seconds: int = 0
    honeypot_target: str | None = None
    evidence: list[str] = field(default_factory=list)
    recommended_rule_updates: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ModelVersion:
    version: str
    node_id: str
    created_at: datetime = field(default_factory=utcnow)
    sample_count: int = 0
    drift_detected: bool = False
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["created_at"] = self.created_at.isoformat()
        return data


@dataclass(slots=True)
class CampaignRecord:
    campaign_id: str
    attack_type: str
    confidence: float
    indicators: dict[str, list[str]] = field(default_factory=dict)
    affected_nodes: list[str] = field(default_factory=list)
    mitre_tags: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=utcnow)
    last_seen: datetime = field(default_factory=utcnow)
    severity: str = "medium"
    status: str = "active"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["created_at"] = self.created_at.isoformat()
        data["last_seen"] = self.last_seen.isoformat()
        return data
