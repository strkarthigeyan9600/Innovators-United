from __future__ import annotations

from dataclasses import asdict
from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from ares.intelligence.engine import DistributedThreatIntelligenceEngine


class ModelUpdateRequest(BaseModel):
    packet: dict = Field(default_factory=dict)


class PolicyUpdateRequest(BaseModel):
    challenge_threshold: float | None = None
    temporary_block_threshold: float | None = None
    permanent_block_threshold: float | None = None
    low_reputation_threshold: float | None = None
    captcha_threshold: float | None = None
    isolate_threshold: float | None = None
    throttle_base: float | None = None
    version: str | None = None


class ReputationUpdateRequest(BaseModel):
    entity_type: str
    entity_id: str
    delta: float = Field(default=-5.0)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    source: str = Field(default="api")


def create_router(engine: DistributedThreatIntelligenceEngine) -> APIRouter:
    router = APIRouter(tags=["ARES Intelligence"])

    @router.get("/health")
    async def health() -> dict:
        return await engine.health()

    @router.get("/intelligence/query")
    async def query_intelligence(client_ip: str | None = None, campaign_id: str | None = None, limit: int = Query(default=100, ge=1, le=500)) -> dict:
        return await engine.query_intelligence(client_ip=client_ip, campaign_id=campaign_id, limit=limit)

    @router.post("/intelligence/share")
    async def share_intelligence() -> dict:
        return await engine.share_intelligence()

    @router.post("/model/update")
    async def model_update(payload: ModelUpdateRequest) -> dict:
        return await engine.update_model(payload.model_dump())

    @router.get("/model/version")
    async def model_version() -> dict:
        latest = engine.store.latest_model_version()
        if latest is None:
            return {"version": engine.model.version, "sample_count": engine.model.sample_count, "drift_threshold": engine.model.drift_threshold}
        return latest

    @router.post("/policy/update")
    async def policy_update(payload: PolicyUpdateRequest) -> dict:
        data = {key: value for key, value in payload.model_dump().items() if value is not None}
        return await engine.update_policy(data)

    @router.get("/reputation/check")
    async def reputation_check(entity_type: str, entity_id: str) -> dict:
        return await engine.reputation_check(entity_type, entity_id)

    @router.post("/reputation/update")
    async def reputation_update(payload: ReputationUpdateRequest) -> dict:
        return await engine.reputation_update(payload.entity_type, payload.entity_id, payload.delta, payload.confidence, source=payload.source)

    @router.get("/campaigns")
    async def campaigns() -> dict:
        return await engine.campaign_summary()

    @router.get("/analytics")
    async def analytics() -> dict:
        return await engine.analytics_snapshot()

    @router.get("/threat/predict")
    async def threat_predict(node_id: str | None = None) -> dict:
        return await engine.predict_threat(node_id=node_id)

    @router.get("/graph/query")
    async def graph_query(node_type: str | None = None, node_id: str | None = None, cypher: bool = False) -> dict:
        return await engine.query_graph(node_type=node_type, node_id=node_id, cypher=cypher)

    @router.get("/model/status")
    async def model_status() -> dict:
        return {
            "model": engine.model.export_update().to_dict(),
            "policy": asdict(engine.policy.profile),
            "graph": engine.graph.summary(),
        }

    return router
