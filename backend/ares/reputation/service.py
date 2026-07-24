from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from ares.models import ReputationRecord, ThreatEvent
from ares.storage import IntelligenceStore


class ReputationService:
    def __init__(self, store: IntelligenceStore) -> None:
        self.store = store

    def _default_record(self, entity_type: str, entity_id: str) -> ReputationRecord:
        return ReputationRecord(entity_type=entity_type, entity_id=entity_id, score=50.0, confidence=0.35, evidence_count=0)

    def check(self, entity_type: str, entity_id: str) -> ReputationRecord:
        return self.store.get_reputation(entity_type, entity_id) or self._default_record(entity_type, entity_id)

    def update(self, entity_type: str, entity_id: str, delta: float, confidence: float, source: str = "local") -> ReputationRecord:
        current = self.check(entity_type, entity_id)
        updated = ReputationRecord(
            entity_type=entity_type,
            entity_id=entity_id,
            score=self._clamp(current.score + delta, 0.0, 100.0),
            confidence=self._clamp(max(current.confidence, confidence), 0.0, 1.0),
            evidence_count=current.evidence_count + 1,
            source=source,
            last_updated=datetime.now(timezone.utc),
        )
        self.store.upsert_reputation(updated)
        return updated

    def update_from_event(self, event: ThreatEvent, delta: float, confidence: float, source: str = "local") -> list[ReputationRecord]:
        records = [
            self.update("ip", event.client_ip, delta, confidence, source),
            self.update("ja4", event.ja4, delta * 0.9, confidence, source),
            self.update("payload_hash", event.payload_hash, delta * 0.8, confidence, source),
            self.update("behavior", event.behavior_signature, delta * 0.7, confidence, source),
        ]
        if event.api_key_id != "unknown":
            records.append(self.update("api_key", event.api_key_id, delta, confidence, source))
        if event.country != "unknown":
            records.append(self.update("country", event.country, delta * 0.5, confidence * 0.8, source))
        return records

    def bulk_apply(self, items: Iterable[tuple[str, str, float, float]]) -> list[ReputationRecord]:
        records: list[ReputationRecord] = []
        for entity_type, entity_id, delta, confidence in items:
            records.append(self.update(entity_type, entity_id, delta, confidence))
        return records

    def top_risk_entities(self, limit: int = 25) -> list[dict[str, object]]:
        return self.store.list_reputation(limit=limit)

    @staticmethod
    def _clamp(value: float, lower: float, upper: float) -> float:
        return max(lower, min(upper, value))
