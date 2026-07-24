from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid

from ares.models import PolicyDecision, ReputationRecord, ThreatEvent


@dataclass(slots=True)
class PolicyProfile:
    challenge_threshold: float = 55.0
    temporary_block_threshold: float = 70.0
    permanent_block_threshold: float = 90.0
    low_reputation_threshold: float = 35.0
    captcha_threshold: float = 60.0
    isolate_threshold: float = 85.0
    throttle_base: float = 1.0
    version: str = "1.0.0"
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class DynamicPolicyEngine:
    def __init__(self, profile: PolicyProfile | None = None) -> None:
        self.profile = profile or PolicyProfile()

    def update_profile(self, **changes: Any) -> PolicyProfile:
        for key, value in changes.items():
            if hasattr(self.profile, key):
                setattr(self.profile, key, value)
        self.profile.updated_at = datetime.now(timezone.utc)
        if "version" not in changes:
            self.profile.version = f"{self.profile.version}+{uuid.uuid4().hex[:6]}"
        return self.profile

    def decide(
        self,
        event: ThreatEvent,
        reputation: ReputationRecord | None = None,
        campaign_confidence: float = 0.0,
        drift_detected: bool = False,
        recent_attack_pressure: float = 0.0,
    ) -> PolicyDecision:
        reputation_score = reputation.score if reputation else 50.0
        confidence = max(event.confidence, reputation.confidence if reputation else 0.0, campaign_confidence)
        evidence: list[str] = []
        throttle = self.profile.throttle_base

        if event.risk_score >= self.profile.permanent_block_threshold or reputation_score <= 10 or campaign_confidence >= 0.92:
            evidence.extend(["persistent-high-risk", "global-campaign-match"] if campaign_confidence >= 0.92 else ["persistent-high-risk"])
            return PolicyDecision(
                action="PERMANENT_BLOCK",
                reason="risk or reputation crossed the permanent block threshold",
                confidence=confidence,
                block_seconds=0,
                evidence=evidence,
                recommended_rule_updates={"rate_limit_multiplier": 0.1, "disable_retries": True},
            )

        if event.risk_score >= self.profile.isolate_threshold or recent_attack_pressure >= 0.75:
            evidence.append("isolation-triggered")
            return PolicyDecision(
                action="ISOLATE",
                reason="traffic should be isolated from the primary trust zone",
                confidence=confidence,
                throttle_multiplier=0.25,
                block_seconds=900,
                evidence=evidence,
                honeypot_target="/honeypot",
                recommended_rule_updates={"isolate_segment": True},
            )

        if event.risk_score >= self.profile.temporary_block_threshold or reputation_score <= self.profile.low_reputation_threshold:
            evidence.append("temporary-block-threshold")
            return PolicyDecision(
                action="TEMPORARY_BLOCK",
                reason="risk and reputation indicate immediate abuse pressure",
                confidence=confidence,
                throttle_multiplier=0.5,
                block_seconds=600,
                evidence=evidence,
                recommended_rule_updates={"burst_capacity": 0.5},
            )

        if event.risk_score >= self.profile.captcha_threshold or drift_detected:
            evidence.append("captcha-or-drift")
            return PolicyDecision(
                action="CAPTCHA",
                reason="automation or drift requires a verification challenge",
                confidence=confidence,
                throttle_multiplier=0.75,
                block_seconds=120,
                evidence=evidence,
                recommended_rule_updates={"challenge_required": True},
            )

        if event.risk_score >= self.profile.challenge_threshold or reputation_score <= 55 or campaign_confidence >= 0.6:
            evidence.append("challenge-threshold")
            return PolicyDecision(
                action="CHALLENGE",
                reason="request is suspicious but not yet block-worthy",
                confidence=confidence,
                throttle_multiplier=0.85,
                block_seconds=60,
                evidence=evidence,
                recommended_rule_updates={"raise_observation_level": True},
            )

        return PolicyDecision(
            action="ALLOW",
            reason="risk and reputation are within policy tolerance",
            confidence=confidence,
            throttle_multiplier=throttle,
            evidence=["within-policy"],
            recommended_rule_updates={"retain_current_policy": True},
        )
