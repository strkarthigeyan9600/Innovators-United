from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
import json

from ares.ai import AIThreatPredictor
from ares.analytics import AnalyticsService
from ares.campaign_detection import CampaignDetector
from ares.config import ARESSettings
from ares.federation import FederatedCoordinator
from ares.graph import KnowledgeGraph
from ares.messaging import EventBus, create_event_bus
from ares.models import ModelVersion, PolicyDecision, ThreatEvent, compact_json, sha256_hex
from ares.online_learning import StreamingThreatModel
from ares.policy_engine import DynamicPolicyEngine, PolicyProfile
from ares.reputation import ReputationService
from ares.security import MessageSigner, choose_autonomous_response
from ares.storage import IntelligenceStore, create_store


@dataclass(slots=True)
class RequestContext:
    client_ip: str
    endpoint: str
    method: str
    user_agent: str
    api_key_id: str
    jwt_subject: str
    country: str
    autonomous_system: str
    payload: dict[str, Any]
    request_size: int
    node_id: str
    headers: dict[str, str] = field(default_factory=dict)


class DistributedThreatIntelligenceEngine:
    def __init__(self, settings: ARESSettings | None = None) -> None:
        self.settings = settings or ARESSettings()
        self.store = create_store(self.settings.database_path) if self.settings.enable_persistence else create_store(":memory:")
        self.bus: EventBus = create_event_bus(self.settings.message_bus_backend, self.settings.redis_url)
        self.signer = MessageSigner(self.settings.federation_secret)
        self.reputation = ReputationService(self.store)
        self.graph = KnowledgeGraph()
        self.campaigns = CampaignDetector(self.store, window_seconds=self.settings.campaign_window_seconds)
        self.model = StreamingThreatModel(drift_window=self.settings.drift_window_size)
        self.predictor = AIThreatPredictor(history_window=self.settings.max_recent_events)
        self.policy = DynamicPolicyEngine(
            PolicyProfile(
                challenge_threshold=self.settings.challenge_risk_threshold,
                temporary_block_threshold=self.settings.temporary_block_risk_threshold,
                permanent_block_threshold=self.settings.permanent_block_risk_threshold,
                version=self.settings.default_policy_version,
            )
        )
        self.analytics = AnalyticsService(self.store, self.reputation, self.graph, self.campaigns)
        self.federation = FederatedCoordinator(self.settings.node_id, self.signer)
        self._event_history: list[dict[str, Any]] = []
        self._last_model_assessment: dict[str, Any] = {}
        self._last_policy_snapshot: dict[str, Any] = asdict(self.policy.profile)
        self._last_packet: dict[str, Any] | None = None
        self.bus.subscribe("threat.event", self._consume_local_event)
        self.bus.subscribe("federation.update", self._consume_remote_update)

    async def process_request(self, context: RequestContext) -> dict[str, Any]:
        event = self._build_event(context)
        vector = [
            float(event.features["req_rate"]),
            float(event.features["payload_size"]),
            float(event.features["error_rate"]),
            float(event.features["unique_ips"]),
            float(event.features["avg_latency"]),
        ]
        assessment = self.model.observe(vector)
        event.risk_score = assessment.risk_score
        event.confidence = max(event.confidence, 0.5 if assessment.drift_detected else 0.35)
        reputation = self.reputation.check("ip", event.client_ip)
        campaign_analysis = self.campaigns.correlate(event, event.attack_type, context.node_id, confidence=max(0.4, assessment.anomaly_score))
        policy_decision = self.policy.decide(
            event,
            reputation=reputation,
            campaign_confidence=campaign_analysis.campaign.confidence,
            drift_detected=assessment.drift_detected,
            recent_attack_pressure=self._recent_attack_pressure(),
        )
        event.decision = policy_decision.action
        event.reason = policy_decision.reason
        event.campaign_id = campaign_analysis.campaign.campaign_id

        self.reputation.update_from_event(event, delta=self._reputation_delta(event, policy_decision), confidence=assessment.anomaly_score, source="local")
        self.graph.ingest_event(event, campaign_id=campaign_analysis.campaign.campaign_id)
        self.predictor.observe_event(event.to_dict())
        self.store.append_event(event)
        self._event_history.append(event.to_dict())
        if len(self._event_history) > self.settings.max_recent_events:
            del self._event_history[: len(self._event_history) - self.settings.max_recent_events]

        self._last_model_assessment = assessment.to_dict()
        self._last_policy_snapshot = asdict(self.policy.profile)
        response = choose_autonomous_response(event, policy_decision)

        packet = self.federation.build_packet(
            self.model,
            event,
            assessment.to_dict(),
            self._last_policy_snapshot,
            self.store.list_reputation(limit=15),
            campaign_analysis.campaign.to_dict(),
        )
        self._last_packet = packet.to_dict()
        await self.bus.publish("threat.event", event.to_dict())
        await self.bus.publish("federation.update", packet.to_dict())

        if self.settings.enable_persistence:
            self.store.store_model_version(ModelVersion(version=self.model.version, node_id=self.settings.node_id, sample_count=self.model.sample_count, drift_detected=assessment.drift_detected, notes=assessment.explanation[0]))
            self.store.store_policy_version(self.policy.profile.version, self.settings.node_id, self._last_policy_snapshot)

        return {
            "event": event.to_dict(),
            "model_assessment": assessment.to_dict(),
            "campaign": campaign_analysis.campaign.to_dict(),
            "policy_decision": policy_decision.to_dict(),
            "autonomous_response": response.to_dict(),
            "federated_packet": packet.to_dict(),
        }

    async def share_intelligence(self) -> dict[str, Any]:
        return self._last_packet or {}

    async def query_intelligence(self, client_ip: str | None = None, campaign_id: str | None = None, limit: int = 100) -> dict[str, Any]:
        return {
            "events": self.store.list_events(limit=limit, client_ip=client_ip, campaign_id=campaign_id),
            "campaigns": self.campaigns.recent_campaigns(limit=limit),
            "reputation": self.store.list_reputation(limit=limit),
        }

    async def update_model(self, payload: dict[str, Any]) -> dict[str, Any]:
        packet = payload.get("packet") if isinstance(payload, dict) else None
        accepted = False
        if isinstance(packet, dict):
            accepted = self.federation.ingest_remote_update(self.model, packet)
            if accepted:
                self.store.store_model_version(ModelVersion(version=self.model.version, node_id=self.settings.node_id, sample_count=self.model.sample_count, drift_detected=False, notes="federated-update"))
        return {"model_version": self.model.version, "sample_count": self.model.sample_count, "drift_threshold": self.model.drift_threshold, "accepted": accepted}

    async def update_policy(self, payload: dict[str, Any]) -> dict[str, Any]:
        profile = self.policy.update_profile(**{k: v for k, v in payload.items() if hasattr(self.policy.profile, k)})
        self.store.store_policy_version(profile.version, self.settings.node_id, asdict(profile))
        self._last_policy_snapshot = asdict(profile)
        return {"version": profile.version, "profile": asdict(profile)}

    async def reputation_check(self, entity_type: str, entity_id: str) -> dict[str, Any]:
        record = self.reputation.check(entity_type, entity_id)
        return record.to_dict()

    async def reputation_update(self, entity_type: str, entity_id: str, delta: float, confidence: float, source: str = "api") -> dict[str, Any]:
        record = self.reputation.update(entity_type, entity_id, delta, confidence, source=source)
        return record.to_dict()

    async def predict_threat(self, node_id: str | None = None) -> dict[str, Any]:
        forecast = self.predictor.predict_next_attack(node_id or self.settings.node_id)
        return forecast.to_dict()

    async def query_graph(self, node_type: str | None = None, node_id: str | None = None, cypher: bool = False) -> dict[str, Any]:
        summary = self.graph.summary()
        context = {}
        if node_type and node_id:
            context = self.graph.entity_context(node_type, node_id)
        cypher_export = self.graph.export_cypher(limit=100) if cypher else []
        return {
            "summary": summary,
            "entity_context": context,
            "cypher_export": cypher_export,
        }

    async def campaign_summary(self) -> dict[str, Any]:
        return self.campaigns.summarize()

    async def analytics_snapshot(self) -> dict[str, Any]:
        return self.analytics.dashboard_snapshot()

    async def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "node_id": self.settings.node_id,
            "cluster_name": self.settings.cluster_name,
            "model_version": self.model.version,
            "policy_version": self.policy.profile.version,
            "federated_version": self.federation.global_version,
            "events_processed": len(self._event_history),
            "message_bus": type(self.bus).__name__,
        }

    def _build_event(self, context: RequestContext) -> ThreatEvent:
        body = context.payload or {}
        payload_hash = sha256_hex(compact_json(body))
        behavior_signature = sha256_hex(compact_json({
            "endpoint": context.endpoint,
            "method": context.method,
            "ua": context.user_agent,
            "payload_size": context.request_size,
            "keys": sorted(body.keys()),
        }))
        attack_type = self._infer_attack_type(context, body)
        features = self._extract_features(context, body)
        return ThreatEvent(
            node_id=context.node_id,
            client_ip=context.client_ip,
            endpoint=context.endpoint,
            method=context.method,
            user_agent=context.user_agent,
            ja4=self._derive_ja4(context),
            payload_hash=payload_hash,
            behavior_signature=behavior_signature,
            request_size=context.request_size,
            risk_score=0.0,
            confidence=0.35,
            attack_type=attack_type,
            mitre_tags=self._mitre_tags(attack_type),
            country=context.country,
            autonomous_system=context.autonomous_system,
            jwt_subject=context.jwt_subject,
            api_key_id=context.api_key_id,
            features=features,
        )

    def _extract_features(self, context: RequestContext, body: dict[str, Any]) -> dict[str, float]:
        keys = len(body)
        text = compact_json(body)
        return {
            "req_rate": float(min(250, 1 + keys * 4 + len(text) / 120.0)),
            "payload_size": float(context.request_size),
            "error_rate": 0.0 if context.api_key_id != "invalid" else 1.0,
            "unique_ips": 1.0,
            "avg_latency": 0.02 + min(1.0, context.request_size / 100000.0),
        }

    def _infer_attack_type(self, context: RequestContext, body: dict[str, Any]) -> str:
        text = compact_json(body).lower()
        if any(term in text for term in ["password", "login", "credential", "auth"]):
            return "credential_stuffing"
        if len(text) > 4000:
            return "payload_fuzzing"
        if any(term in text for term in ["bot", "scrape", "crawl"]):
            return "scraping"
        if context.api_key_id == "invalid":
            return "brute_force"
        return "baseline"

    def _mitre_tags(self, attack_type: str) -> list[str]:
        mapping = {
            "credential_stuffing": ["T1110"],
            "payload_fuzzing": ["T1601"],
            "scraping": ["T1213"],
            "brute_force": ["T1110"],
            "baseline": [],
        }
        return mapping.get(attack_type, [])

    def _derive_ja4(self, context: RequestContext) -> str:
        material = compact_json({"ua": context.user_agent, "endpoint": context.endpoint, "method": context.method, "node": context.node_id})
        digest = sha256_hex(material)
        return f"ja4-{digest[:12]}"

    def _recent_attack_pressure(self) -> float:
        if not self._event_history:
            return 0.0
        recent = self._event_history[-25:]
        score = sum(1 for item in recent if item.get("decision") != "ALLOW")
        return min(1.0, score / max(1, len(recent)))

    def _reputation_delta(self, event: ThreatEvent, decision: PolicyDecision) -> float:
        if decision.action == "PERMANENT_BLOCK":
            return -35.0
        if decision.action == "TEMPORARY_BLOCK":
            return -22.0
        if decision.action == "CAPTCHA":
            return -14.0
        if decision.action == "CHALLENGE":
            return -6.0
        if event.attack_type == "baseline":
            return 1.5
        return -3.0

    async def _consume_local_event(self, topic: str, payload: dict[str, Any]) -> None:
        return None

    async def _consume_remote_update(self, topic: str, payload: dict[str, Any]) -> None:
        if payload.get("node_id") == self.settings.node_id:
            return None
        self.federation.ingest_remote_update(self.model, payload)
        return None


_ENGINE: DistributedThreatIntelligenceEngine | None = None


def create_engine(settings: ARESSettings | None = None) -> DistributedThreatIntelligenceEngine:
    return DistributedThreatIntelligenceEngine(settings=settings)


def get_engine() -> DistributedThreatIntelligenceEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = create_engine()
    return _ENGINE
