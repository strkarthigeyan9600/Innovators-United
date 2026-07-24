from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any
import json
import uuid

from ares.models import CampaignRecord, ThreatEvent
from ares.storage import IntelligenceStore


MITRE_MAP = {
    "credential_stuffing": ["T1110"],
    "brute_force": ["T1110"],
    "scraping": ["T1213", "T1087"],
    "payload_fuzzing": ["T1601"],
    "bot": ["T1056", "T1499"],
    "distributed": ["T1071", "T1090"],
}


@dataclass(slots=True)
class CampaignAnalysis:
    campaign: CampaignRecord
    similarity: float
    matched_events: int

    def to_dict(self) -> dict[str, Any]:
        return {"campaign": self.campaign.to_dict(), "similarity": self.similarity, "matched_events": self.matched_events}


class CampaignDetector:
    def __init__(self, store: IntelligenceStore, window_seconds: int = 1800) -> None:
        self.store = store
        self.window_seconds = window_seconds

    def correlate(self, event: ThreatEvent, attack_type: str, node_id: str, confidence: float) -> CampaignAnalysis:
        recent_events = self.store.list_events(limit=500)
        window_cutoff = datetime.now(timezone.utc) - timedelta(seconds=self.window_seconds)
        related = []
        for row in recent_events:
            created = datetime.fromisoformat(row["created_at"])
            if created < window_cutoff:
                continue
            if self._similar(event, row):
                related.append(row)

        similarity = self._campaign_similarity(event, related)
        campaign_id = self._campaign_id(event, related)
        indicators = {
            "client_ips": sorted({event.client_ip, *[row["client_ip"] for row in related]}),
            "ja4": sorted({event.ja4, *[row["ja4"] for row in related]}),
            "payload_hashes": sorted({event.payload_hash, *[row["payload_hash"] for row in related]}),
            "endpoints": sorted({event.endpoint, *[row["endpoint"] for row in related]}),
        }
        affected_nodes = sorted({event.node_id, *[row["node_id"] for row in related]})
        mitre_tags = sorted({tag for label in [attack_type, event.attack_type] for tag in MITRE_MAP.get(label, [])})
        severity = self._severity(confidence, len(related), event.risk_score)
        campaign = CampaignRecord(
            campaign_id=campaign_id,
            attack_type=attack_type,
            confidence=confidence if similarity == 0 else min(1.0, (confidence + similarity) / 2.0),
            indicators=indicators,
            affected_nodes=affected_nodes,
            mitre_tags=mitre_tags,
            severity=severity,
            status="active",
        )
        self.store.store_campaign(campaign)
        return CampaignAnalysis(campaign=campaign, similarity=similarity, matched_events=len(related))

    def recent_campaigns(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.store.list_campaigns(limit=limit)

    def summarize(self) -> dict[str, Any]:
        campaigns = self.store.list_campaigns(limit=1000)
        active = [item for item in campaigns if item.get("status") == "active"]
        return {
            "total_campaigns": len(campaigns),
            "active_campaigns": len(active),
            "high_severity_campaigns": len([item for item in campaigns if item.get("severity") == "high"]),
            "recent_campaigns": campaigns[:20],
        }

    def _similar(self, event: ThreatEvent, row: dict[str, Any]) -> bool:
        shared = 0
        if event.ja4 == row["ja4"]:
            shared += 2
        if event.payload_hash == row["payload_hash"]:
            shared += 2
        if event.attack_type == row["attack_type"]:
            shared += 1
        if event.endpoint == row["endpoint"]:
            shared += 1
        return shared >= 3

    def _campaign_similarity(self, event: ThreatEvent, related: list[dict[str, Any]]) -> float:
        if not related:
            return 0.0
        signatures = [f"{row['ja4']}::{row['payload_hash']}::{row['attack_type']}" for row in related]
        digest = sha256("|".join([event.ja4, event.payload_hash, event.attack_type, *signatures]).encode("utf-8")).hexdigest()
        return min(1.0, (int(digest[:8], 16) % 1000) / 1000.0)

    def _campaign_id(self, event: ThreatEvent, related: list[dict[str, Any]]) -> str:
        basis = [event.client_ip, event.ja4, event.payload_hash, event.behavior_signature, str(len(related))]
        return f"cmp-{uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(basis, sort_keys=True))}"

    def _severity(self, confidence: float, matched_events: int, risk_score: float) -> str:
        score = confidence * 100 + matched_events * 8 + risk_score * 0.35
        if score >= 140:
            return "critical"
        if score >= 100:
            return "high"
        if score >= 60:
            return "medium"
        return "low"
