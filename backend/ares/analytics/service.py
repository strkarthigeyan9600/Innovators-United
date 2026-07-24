from __future__ import annotations

from collections import Counter
from typing import Any

from ares.campaign_detection import CampaignDetector
from ares.graph import KnowledgeGraph
from ares.reputation import ReputationService
from ares.storage import IntelligenceStore


class AnalyticsService:
    def __init__(self, store: IntelligenceStore, reputation: ReputationService, graph: KnowledgeGraph, campaigns: CampaignDetector) -> None:
        self.store = store
        self.reputation = reputation
        self.graph = graph
        self.campaigns = campaigns

    def dashboard_snapshot(self) -> dict[str, Any]:
        events = self.store.list_events(limit=500)
        campaigns = self.store.list_campaigns(limit=100)
        reputation = self.store.list_reputation(limit=100)
        geo_counts = Counter(event.get("country", "unknown") for event in events)
        attack_counts = Counter(event.get("attack_type", "unknown") for event in events)
        decisions = Counter(event.get("decision", "unknown") for event in events)
        risk_values = [float(event.get("risk_score", 0.0)) for event in events]
        average_risk = sum(risk_values) / len(risk_values) if risk_values else 0.0
        latest_model = self.store.latest_model_version()
        latest_policy = self.store.latest_policy_version()
        return {
            "global_attack_map": dict(geo_counts),
            "attack_timeline": events[:50],
            "campaign_view": campaigns,
            "ai_decisions": dict(decisions),
            "model_accuracy_proxy": {
                "average_risk": round(average_risk, 2),
                "sample_count": latest_model.get("sample_count", 0) if latest_model else 0,
                "model_version": latest_model.get("version") if latest_model else "unknown",
            },
            "learning_progress": {
                "model_version": latest_model.get("version") if latest_model else "unknown",
                "policy_version": latest_policy.get("version") if latest_policy else "unknown",
                "reputation_records": len(reputation),
            },
            "federated_status": {
                "nodes": sorted({event.get("node_id", "local") for event in events}),
                "campaigns": len(campaigns),
            },
            "threat_trends": dict(attack_counts),
            "heatmaps": dict(geo_counts),
            "risk_evolution": [float(event.get("risk_score", 0.0)) for event in events[:100]],
            "graph": self.graph.summary(),
        }
