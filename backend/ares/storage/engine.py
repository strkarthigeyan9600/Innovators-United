from __future__ import annotations

from datetime import datetime, timezone
import json
import sqlite3
from threading import RLock
from typing import Any

from ares.models import CampaignRecord, ModelVersion, ReputationRecord, ThreatEvent


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class IntelligenceStore:
    def __init__(self, database_path: str) -> None:
        self.database_path = database_path
        self._lock = RLock()
        self._conn = sqlite3.connect(database_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS intelligence_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    method TEXT NOT NULL,
                    user_agent TEXT NOT NULL,
                    ja4 TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    behavior_signature TEXT NOT NULL,
                    request_size INTEGER NOT NULL,
                    risk_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    attack_type TEXT NOT NULL,
                    mitre_tags TEXT NOT NULL,
                    country TEXT NOT NULL,
                    autonomous_system TEXT NOT NULL,
                    jwt_subject TEXT NOT NULL,
                    api_key_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    campaign_id TEXT,
                    features TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS reputation (
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    evidence_count INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    last_updated TEXT NOT NULL,
                    PRIMARY KEY (entity_type, entity_id)
                );

                CREATE TABLE IF NOT EXISTS campaigns (
                    campaign_id TEXT PRIMARY KEY,
                    attack_type TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    indicators TEXT NOT NULL,
                    affected_nodes TEXT NOT NULL,
                    mitre_tags TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS model_versions (
                    version TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    sample_count INTEGER NOT NULL,
                    drift_detected INTEGER NOT NULL,
                    notes TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_versions (
                    version TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def append_event(self, event: ThreatEvent) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO intelligence_events (
                    event_id, node_id, client_ip, endpoint, method, user_agent, ja4,
                    payload_hash, behavior_signature, request_size, risk_score, confidence,
                    attack_type, mitre_tags, country, autonomous_system, jwt_subject,
                    api_key_id, decision, reason, campaign_id, features, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.fingerprint(),
                    event.node_id,
                    event.client_ip,
                    event.endpoint,
                    event.method,
                    event.user_agent,
                    event.ja4,
                    event.payload_hash,
                    event.behavior_signature,
                    event.request_size,
                    event.risk_score,
                    event.confidence,
                    event.attack_type,
                    json.dumps(event.mitre_tags, sort_keys=True),
                    event.country,
                    event.autonomous_system,
                    event.jwt_subject,
                    event.api_key_id,
                    event.decision,
                    event.reason,
                    event.campaign_id,
                    json.dumps(event.features, sort_keys=True),
                    event.timestamp.isoformat(),
                ),
            )

    def list_events(self, limit: int = 100, client_ip: str | None = None, campaign_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM intelligence_events"
        clauses = []
        params: list[Any] = []
        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip)
        if campaign_id:
            clauses.append("campaign_id = ?")
            params.append(campaign_id)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def upsert_reputation(self, record: ReputationRecord) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO reputation (entity_type, entity_id, score, confidence, evidence_count, source, last_updated)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(entity_type, entity_id) DO UPDATE SET
                    score = excluded.score,
                    confidence = excluded.confidence,
                    evidence_count = excluded.evidence_count,
                    source = excluded.source,
                    last_updated = excluded.last_updated
                """,
                (record.entity_type, record.entity_id, record.score, record.confidence, record.evidence_count, record.source, record.last_updated.isoformat()),
            )

    def get_reputation(self, entity_type: str, entity_id: str) -> ReputationRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM reputation WHERE entity_type = ? AND entity_id = ?",
                (entity_type, entity_id),
            ).fetchone()
        if row is None:
            return None
        return ReputationRecord(
            entity_type=row["entity_type"],
            entity_id=row["entity_id"],
            score=float(row["score"]),
            confidence=float(row["confidence"]),
            evidence_count=int(row["evidence_count"]),
            source=row["source"],
            last_updated=datetime.fromisoformat(row["last_updated"]),
        )

    def list_reputation(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM reputation ORDER BY score ASC LIMIT ?", (limit,)).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def store_campaign(self, campaign: CampaignRecord) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO campaigns (campaign_id, attack_type, confidence, indicators, affected_nodes, mitre_tags, severity, status, created_at, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(campaign_id) DO UPDATE SET
                    attack_type = excluded.attack_type,
                    confidence = excluded.confidence,
                    indicators = excluded.indicators,
                    affected_nodes = excluded.affected_nodes,
                    mitre_tags = excluded.mitre_tags,
                    severity = excluded.severity,
                    status = excluded.status,
                    last_seen = excluded.last_seen
                """,
                (
                    campaign.campaign_id,
                    campaign.attack_type,
                    campaign.confidence,
                    json.dumps(campaign.indicators, sort_keys=True),
                    json.dumps(campaign.affected_nodes, sort_keys=True),
                    json.dumps(campaign.mitre_tags, sort_keys=True),
                    campaign.severity,
                    campaign.status,
                    campaign.created_at.isoformat(),
                    campaign.last_seen.isoformat(),
                ),
            )

    def list_campaigns(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM campaigns ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def store_model_version(self, model_version: ModelVersion) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO model_versions (version, node_id, sample_count, drift_detected, notes, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(version) DO UPDATE SET
                    node_id = excluded.node_id,
                    sample_count = excluded.sample_count,
                    drift_detected = excluded.drift_detected,
                    notes = excluded.notes,
                    created_at = excluded.created_at
                """,
                (model_version.version, model_version.node_id, model_version.sample_count, int(model_version.drift_detected), model_version.notes, model_version.created_at.isoformat()),
            )

    def latest_model_version(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM model_versions ORDER BY created_at DESC LIMIT 1").fetchone()
        return self._row_to_dict(row) if row else None

    def store_policy_version(self, version: str, node_id: str, payload: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO policy_versions (version, node_id, payload, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(version) DO UPDATE SET
                    node_id = excluded.node_id,
                    payload = excluded.payload,
                    created_at = excluded.created_at
                """,
                (version, node_id, json.dumps(payload, sort_keys=True, default=str), _utcnow()),
            )

    def latest_policy_version(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM policy_versions ORDER BY created_at DESC LIMIT 1").fetchone()
        return self._row_to_dict(row) if row else None

    def _row_to_dict(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        data = dict(row)
        for key in ("mitre_tags", "features", "indicators", "affected_nodes", "payload"):
            value = data.get(key)
            if isinstance(value, str):
                try:
                    data[key] = json.loads(value)
                except json.JSONDecodeError:
                    pass
        return data


def create_store(database_path: str) -> IntelligenceStore:
    return IntelligenceStore(database_path)
