from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from math import sqrt
from statistics import mean
from typing import Any


@dataclass(slots=True)
class FeatureStats:
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    min_value: float = 0.0
    max_value: float = 0.0

    def update(self, value: float) -> None:
        if self.count == 0:
            self.count = 1
            self.mean = value
            self.m2 = 0.0
            self.min_value = value
            self.max_value = value
            return

        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2
        self.min_value = min(self.min_value, value)
        self.max_value = max(self.max_value, value)

    @property
    def variance(self) -> float:
        if self.count < 2:
            return 0.0
        return self.m2 / (self.count - 1)


@dataclass(slots=True)
class ModelAssessment:
    risk_score: float
    anomaly_score: float
    drift_score: float
    feature_importance: dict[str, float]
    explanation: list[str]
    version: str
    sample_count: int
    drift_detected: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FederatedModelUpdate:
    node_id: str
    version: str
    sample_count: int
    feature_stats: dict[str, dict[str, float]]
    threshold_adjustment: float
    drift_detected: bool
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class StreamingThreatModel:
    def __init__(self, feature_names: list[str] | None = None, drift_window: int = 64) -> None:
        self.feature_names = feature_names or ["req_rate", "payload_size", "error_rate", "unique_ips", "avg_latency"]
        self.drift_window = drift_window
        self.version = "1.0.0"
        self.sample_count = 0
        self.feature_stats = {name: FeatureStats() for name in self.feature_names}
        self.recent_risks: list[float] = []
        self.recent_vectors: list[list[float]] = []
        self.drift_threshold = 0.22

    def observe(self, vector: list[float]) -> ModelAssessment:
        self.sample_count += 1
        for name, value in zip(self.feature_names, vector, strict=False):
            self.feature_stats[name].update(float(value))

        scores = self._feature_scores(vector)
        anomaly_score = min(1.0, sum(scores.values()) / max(1, len(scores)))
        drift_score = self._drift_score(vector)
        risk_score = min(100.0, anomaly_score * 70.0 + drift_score * 30.0)

        self.recent_risks.append(risk_score)
        self.recent_vectors.append(vector)
        if len(self.recent_risks) > self.drift_window:
            self.recent_risks.pop(0)
            self.recent_vectors.pop(0)

        drift_detected = drift_score >= self.drift_threshold
        if drift_detected:
            self._recalibrate_thresholds()

        explanation = [f"{name}={scores[name]:.3f}" for name in self.feature_names if name in scores and scores[name] > 0.1]
        if not explanation:
            explanation = ["within-baseline-distribution"]

        return ModelAssessment(
            risk_score=risk_score,
            anomaly_score=anomaly_score,
            drift_score=drift_score,
            feature_importance=scores,
            explanation=explanation,
            version=self.version,
            sample_count=self.sample_count,
            drift_detected=drift_detected,
        )

    def export_update(self) -> FederatedModelUpdate:
        return FederatedModelUpdate(
            node_id="local",
            version=self.version,
            sample_count=self.sample_count,
            feature_stats={name: {"count": stat.count, "mean": stat.mean, "variance": stat.variance, "min": stat.min_value, "max": stat.max_value} for name, stat in self.feature_stats.items()},
            threshold_adjustment=self.drift_threshold,
            drift_detected=any(score >= self.drift_threshold for score in self.recent_risks[-min(len(self.recent_risks), self.drift_window):]),
        )

    def apply_federated_update(self, update: FederatedModelUpdate) -> None:
        for name, stats in update.feature_stats.items():
            current = self.feature_stats.setdefault(name, FeatureStats())
            if stats.get("count", 0) <= 0:
                continue
            weighted_mean = (current.mean * current.count + stats["mean"] * stats["count"]) / max(1, current.count + stats["count"])
            current.count += int(stats["count"])
            current.mean = weighted_mean
            current.m2 = max(current.m2, stats.get("variance", 0.0) * max(0, int(stats["count"]) - 1))
            current.min_value = stats.get("min", current.min_value)
            current.max_value = stats.get("max", current.max_value)
        self.version = update.version
        self.drift_threshold = max(0.1, min(0.5, update.threshold_adjustment))

    def _feature_scores(self, vector: list[float]) -> dict[str, float]:
        scores: dict[str, float] = {}
        for name, value in zip(self.feature_names, vector, strict=False):
            stats = self.feature_stats[name]
            if stats.count < 2 or stats.variance <= 0:
                scores[name] = 0.0
                continue
            deviation = abs(value - stats.mean) / max(1e-6, sqrt(stats.variance))
            scores[name] = min(1.0, deviation / 3.5)
        return scores

    def _drift_score(self, vector: list[float]) -> float:
        if len(self.recent_vectors) < 8:
            return 0.0
        baseline_vectors = self.recent_vectors[:-1]
        if not baseline_vectors:
            return 0.0
        baseline = [mean(values) for values in zip(*baseline_vectors, strict=False)]
        deltas = [abs(cur - base) / max(1.0, abs(base) + 1e-6) for cur, base in zip(vector, baseline, strict=False)]
        return min(1.0, sum(deltas) / max(1, len(deltas)))

    def _recalibrate_thresholds(self) -> None:
        self.version = f"{self.version}+drift"
        self.drift_threshold = min(0.45, self.drift_threshold + 0.02)
