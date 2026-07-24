from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
import math


@dataclass(slots=True)
class ThreatPredictionForecast:
    node_id: str
    target_endpoint: str
    likely_attacker: str
    predicted_severity: str
    confidence: float
    expected_attack_vector: str
    time_window_seconds: int
    predicted_risk_delta: float
    recommended_policy_action: str
    explanation: list[str]
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AIThreatPredictor:
    def __init__(self, history_window: int = 100) -> None:
        self.history_window = history_window
        self._sequence_history: list[dict[str, Any]] = []
        self._endpoint_frequency: dict[str, int] = {}
        self._attacker_frequency: dict[str, int] = {}
        self._vector_frequency: dict[str, int] = {}

    def observe_event(self, event_dict: dict[str, Any]) -> None:
        self._sequence_history.append(event_dict)
        if len(self._sequence_history) > self.history_window:
            self._sequence_history.pop(0)

        endpoint = str(event_dict.get("endpoint", "/"))
        client_ip = str(event_dict.get("client_ip", "unknown"))
        attack_type = str(event_dict.get("attack_type", "baseline"))

        self._endpoint_frequency[endpoint] = self._endpoint_frequency.get(endpoint, 0) + 1
        self._attacker_frequency[client_ip] = self._attacker_frequency.get(client_ip, 0) + 1
        self._vector_frequency[attack_type] = self._vector_frequency.get(attack_type, 0) + 1

    def predict_next_attack(self, node_id: str = "node-1") -> ThreatPredictionForecast:
        if not self._sequence_history:
            return ThreatPredictionForecast(
                node_id=node_id,
                target_endpoint="/api/v1/secure-endpoint",
                likely_attacker="127.0.0.1",
                predicted_severity="low",
                confidence=0.5,
                expected_attack_vector="baseline",
                time_window_seconds=300,
                predicted_risk_delta=0.0,
                recommended_policy_action="ALLOW",
                explanation=["Insufficient historical sequences for prediction, defaulting to baseline."],
            )

        # 1. Target Endpoint Prediction (most frequent active attack target)
        target_endpoint = max(self._endpoint_frequency.items(), key=lambda x: x[1])[0]

        # 2. Likely Attacker Prediction
        likely_attacker = max(self._attacker_frequency.items(), key=lambda x: x[1])[0]

        # 3. Attack Vector Prediction
        expected_vector = max(self._vector_frequency.items(), key=lambda x: x[1])[0]

        # 4. Risk Trend Calculation via Exponential Weighted Moving Average (EWMA)
        recent_risks = [float(item.get("risk_score", 0.0)) for item in self._sequence_history[-20:]]
        ewma_risk = 0.0
        alpha = 0.3
        for r in recent_risks:
            ewma_risk = alpha * r + (1 - alpha) * ewma_risk

        recent_high_risks = [r for r in recent_risks if r > 50.0]
        attack_density = len(recent_high_risks) / max(1, len(recent_risks))

        # 5. Predicted Severity & Recommended Response
        predicted_risk_delta = float(round(ewma_risk * (1.0 + attack_density), 2))
        
        if predicted_risk_delta >= 75.0:
            severity = "critical"
            recommended_action = "TEMPORARY_BLOCK"
            confidence = min(0.95, 0.65 + attack_density * 0.3)
        elif predicted_risk_delta >= 50.0:
            severity = "high"
            recommended_action = "CAPTCHA"
            confidence = min(0.88, 0.55 + attack_density * 0.3)
        elif predicted_risk_delta >= 25.0:
            severity = "medium"
            recommended_action = "CHALLENGE"
            confidence = min(0.75, 0.45 + attack_density * 0.2)
        else:
            severity = "low"
            recommended_action = "ALLOW"
            confidence = 0.60

        explanation = [
            f"Sequence model observed {len(self._sequence_history)} events.",
            f"Dominant attack vector forecast: '{expected_vector}'.",
            f"Predicted risk trend EWMA={ewma_risk:.2f} with attack density={attack_density:.2f}.",
            f"Target endpoint probability highest for '{target_endpoint}'.",
        ]

        return ThreatPredictionForecast(
            node_id=node_id,
            target_endpoint=target_endpoint,
            likely_attacker=likely_attacker,
            predicted_severity=severity,
            confidence=float(round(confidence, 2)),
            expected_attack_vector=expected_vector,
            time_window_seconds=300,
            predicted_risk_delta=predicted_risk_delta,
            recommended_policy_action=recommended_action,
            explanation=explanation,
        )
