from __future__ import annotations

from dataclasses import asdict, dataclass

from ares.models import PolicyDecision, ThreatEvent


@dataclass(slots=True)
class AutonomousResponse:
    action: str
    ttl_seconds: int
    route: str
    explanation: str
    metadata: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def choose_autonomous_response(event: ThreatEvent, decision: PolicyDecision) -> AutonomousResponse:
    metadata = {
        "risk_score": event.risk_score,
        "confidence": decision.confidence,
        "campaign_id": event.campaign_id,
        "evidence": decision.evidence,
    }

    if decision.action == "PERMANENT_BLOCK":
        return AutonomousResponse("PERMANENT_BLOCK", 0, "deny", f"Persistent attack pattern detected for {event.indicator_key()}", metadata)
    if decision.action == "TEMPORARY_BLOCK":
        return AutonomousResponse("TEMPORARY_BLOCK", max(300, decision.block_seconds or 600), "deny", "High-confidence attack signal requires temporary isolation", metadata)
    if decision.action == "CAPTCHA":
        return AutonomousResponse("CAPTCHA", 120, "challenge", "Behavior indicates automation or abuse; challenge before permitting access", metadata)
    if decision.action == "HONEYPOT":
        return AutonomousResponse("HONEYPOT", 1800, decision.honeypot_target or "/honeypot", "Route suspicious traffic to a controlled decoy", metadata)
    if decision.action == "ISOLATE":
        return AutonomousResponse("ISOLATE", 600, "isolate", "Traffic should be quarantined from normal processing", metadata)
    if decision.action == "CHALLENGE":
        return AutonomousResponse("CHALLENGE", 60, "challenge", "Request is allowed only after additional verification", metadata)
    return AutonomousResponse("ALLOW", 0, "allow", "Request is within acceptable policy and reputation bounds", metadata)
