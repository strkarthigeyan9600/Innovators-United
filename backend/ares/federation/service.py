from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any

from ares.models import ThreatEvent, compact_json
from ares.online_learning import FederatedModelUpdate, StreamingThreatModel
from ares.security import MessageSigner


@dataclass(slots=True)
class FederatedIntelligencePacket:
    node_id: str
    model_version: str
    policy_version: str
    timestamp: str
    intelligence: dict[str, Any]
    model_update: dict[str, Any]
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "model_version": self.model_version,
            "policy_version": self.policy_version,
            "timestamp": self.timestamp,
            "intelligence": self.intelligence,
            "model_update": self.model_update,
            "signature": self.signature,
        }


class FederatedCoordinator:
    def __init__(self, node_id: str, signer: MessageSigner) -> None:
        self.node_id = node_id
        self.signer = signer
        self.global_version = 1
        self.last_packet: FederatedIntelligencePacket | None = None

    def build_packet(
        self,
        model: StreamingThreatModel,
        event: ThreatEvent,
        model_assessment: dict[str, Any],
        policy_snapshot: dict[str, Any],
        reputation_snapshot: list[dict[str, Any]],
        campaign_snapshot: dict[str, Any],
    ) -> FederatedIntelligencePacket:
        update = model.export_update().to_dict()
        intelligence = {
            "event_fingerprint": event.fingerprint(),
            "indicator_key": event.indicator_key(),
            "attack_type": event.attack_type,
            "risk_score": event.risk_score,
            "confidence": event.confidence,
            "policy_action": event.decision,
            "reputation_samples": reputation_snapshot[:10],
            "campaign_snapshot": campaign_snapshot,
            "model_assessment": model_assessment,
            "compressed_intelligence": {
                "signal_hash": sha256(compact_json({"event": event.to_dict(), "assessment": model_assessment}).encode("utf-8")).hexdigest(),
                "feature_profile": {name: stats["mean"] for name, stats in update["feature_stats"].items()},
            },
        }
        timestamp = datetime.now(timezone.utc).isoformat()
        packet_body = {
            "node_id": self.node_id,
            "model_version": update["version"],
            "policy_version": policy_snapshot.get("version", "unknown"),
            "timestamp": timestamp,
            "intelligence": intelligence,
            "model_update": update,
        }
        signature = self.signer.sign(packet_body)
        packet = FederatedIntelligencePacket(
            node_id=self.node_id,
            model_version=update["version"],
            policy_version=policy_snapshot.get("version", "unknown"),
            timestamp=timestamp,
            intelligence=intelligence,
            model_update=update,
            signature=signature,
        )
        self.last_packet = packet
        self.global_version += 1
        return packet

    def verify_packet(self, packet: dict[str, Any]) -> bool:
        signature = packet.get("signature", "")
        payload = {key: value for key, value in packet.items() if key != "signature"}
        return self.signer.verify(payload, signature)

    def ingest_remote_update(self, model: StreamingThreatModel, packet: dict[str, Any]) -> bool:
        if not self.verify_packet(packet):
            return False
        update = packet.get("model_update", {})
        if not update:
            return False
        federated = FederatedModelUpdate(
            node_id=packet.get("node_id", "remote"),
            version=packet.get("model_version", model.version),
            sample_count=int(update.get("sample_count", 0)),
            feature_stats=update.get("feature_stats", {}),
            threshold_adjustment=float(update.get("threshold_adjustment", model.drift_threshold)),
            drift_detected=bool(update.get("drift_detected", False)),
        )
        model.apply_federated_update(federated)
        return True
