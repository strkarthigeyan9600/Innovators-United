from dataclasses import dataclass, field
import os
import socket


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off"}


def _default_db_path() -> str:
    return os.getenv("ARES_INTELLIGENCE_DB", os.path.join(os.path.dirname(__file__), "ares_intelligence.db"))


@dataclass(slots=True)
class ARESSettings:
    node_id: str = field(default_factory=socket.gethostname)
    cluster_name: str = field(default_factory=lambda: os.getenv("ARES_CLUSTER_NAME", "ares-global-network"))
    instance_region: str = field(default_factory=lambda: os.getenv("ARES_INSTANCE_REGION", "local"))
    message_bus_backend: str = field(default_factory=lambda: os.getenv("ARES_MESSAGE_BUS_BACKEND", "memory"))
    redis_url: str = field(default_factory=lambda: os.getenv("ARES_REDIS_URL", "redis://localhost:6379/0"))
    database_path: str = field(default_factory=_default_db_path)
    api_secret: str = field(default_factory=lambda: os.getenv("ARES_API_SECRET", "ares_secure_key_2026"))
    federation_secret: str = field(default_factory=lambda: os.getenv("ARES_FEDERATION_SECRET", "ares_federation_secret"))
    enable_persistence: bool = field(default_factory=lambda: _env_bool("ARES_ENABLE_PERSISTENCE", True))
    enable_autonomous_response: bool = field(default_factory=lambda: _env_bool("ARES_ENABLE_AUTONOMOUS_RESPONSE", True))
    enable_federation: bool = field(default_factory=lambda: _env_bool("ARES_ENABLE_FEDERATION", True))
    allow_raw_request_storage: bool = field(default_factory=lambda: _env_bool("ARES_ALLOW_RAW_REQUEST_STORAGE", False))
    default_policy_version: str = field(default_factory=lambda: os.getenv("ARES_POLICY_VERSION", "1.0.0"))
    default_model_version: str = field(default_factory=lambda: os.getenv("ARES_MODEL_VERSION", "1.0.0"))
    max_recent_events: int = field(default_factory=lambda: int(os.getenv("ARES_MAX_RECENT_EVENTS", "2000")))
    campaign_window_seconds: int = field(default_factory=lambda: int(os.getenv("ARES_CAMPAIGN_WINDOW_SECONDS", "1800")))
    drift_window_size: int = field(default_factory=lambda: int(os.getenv("ARES_DRIFT_WINDOW_SIZE", "64")))
    high_risk_threshold: float = field(default_factory=lambda: float(os.getenv("ARES_HIGH_RISK_THRESHOLD", "80")))
    challenge_risk_threshold: float = field(default_factory=lambda: float(os.getenv("ARES_CHALLENGE_RISK_THRESHOLD", "55")))
    temporary_block_risk_threshold: float = field(default_factory=lambda: float(os.getenv("ARES_TEMP_BLOCK_RISK_THRESHOLD", "70")))
    permanent_block_risk_threshold: float = field(default_factory=lambda: float(os.getenv("ARES_PERM_BLOCK_RISK_THRESHOLD", "90")))

