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
