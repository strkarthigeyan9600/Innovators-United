from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import time


def _canonical_json(payload: object) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


@dataclass(slots=True)
class MessageSigner:
    secret: str

    def sign(self, payload: object) -> str:
        message = _canonical_json(payload).encode("utf-8")
        return hmac.new(self.secret.encode("utf-8"), message, sha256).hexdigest()

    def verify(self, payload: object, signature: str) -> bool:
        expected = self.sign(payload)
        return hmac.compare_digest(expected, signature)


class ReplayGuard:
    def __init__(self, ttl_seconds: int = 300):
        self.ttl_seconds = ttl_seconds
        self._seen: dict[str, float] = {}

    def accept(self, nonce: str, timestamp: float | None = None) -> bool:
        now = time.time()
        event_time = timestamp or now
        if abs(now - event_time) > self.ttl_seconds:
            return False
        self._cleanup(now)
        if nonce in self._seen:
            return False
        self._seen[nonce] = now
        return True

    def _cleanup(self, now: float) -> None:
        expired = [nonce for nonce, seen_at in self._seen.items() if now - seen_at > self.ttl_seconds]
        for nonce in expired:
            self._seen.pop(nonce, None)
