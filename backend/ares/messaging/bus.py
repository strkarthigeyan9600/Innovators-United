from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
import asyncio
import json
import time


EventHandler = Callable[[str, dict[str, Any]], Awaitable[None]]


class EventBus:
    async def publish(self, topic: str, payload: dict[str, Any]) -> None:  # pragma: no cover - protocol
        raise NotImplementedError

    def subscribe(self, topic: str, handler: EventHandler) -> None:  # pragma: no cover - protocol
        raise NotImplementedError


@dataclass(slots=True)
class InMemoryEventBus(EventBus):
    subscribers: dict[str, list[EventHandler]] = field(default_factory=lambda: defaultdict(list))
    history: list[dict[str, Any]] = field(default_factory=list)
    max_history: int = 2000

    async def publish(self, topic: str, payload: dict[str, Any]) -> None:
        record = {"topic": topic, "payload": payload, "timestamp": time.time()}
        self.history.append(record)
        if len(self.history) > self.max_history:
            del self.history[: len(self.history) - self.max_history]

        handlers = list(self.subscribers.get(topic, []))
        if not handlers:
            return

        await asyncio.gather(*(handler(topic, payload) for handler in handlers))

    def subscribe(self, topic: str, handler: EventHandler) -> None:
        self.subscribers[topic].append(handler)

    def snapshot(self) -> list[dict[str, Any]]:
        return list(self.history)


class RedisStreamEventBus(EventBus):
    def __init__(self, redis_url: str, stream_prefix: str = "ares:intelligence") -> None:
        try:
            import redis.asyncio as redis  # type: ignore
        except Exception as exc:  # pragma: no cover - optional dependency fallback
            raise RuntimeError("Redis event bus requested but redis is unavailable") from exc

        self._redis = redis.from_url(redis_url, decode_responses=True)
        self.stream_prefix = stream_prefix
        self.subscribers: dict[str, list[EventHandler]] = defaultdict(list)

    async def publish(self, topic: str, payload: dict[str, Any]) -> None:
        stream = f"{self.stream_prefix}:{topic}"
        message = {"payload": json.dumps(payload, sort_keys=True), "timestamp": str(time.time())}
        await self._redis.xadd(stream, message, maxlen=2000, approximate=True)
        handlers = list(self.subscribers.get(topic, []))
        if handlers:
            await asyncio.gather(*(handler(topic, payload) for handler in handlers))

    def subscribe(self, topic: str, handler: EventHandler) -> None:
        self.subscribers[topic].append(handler)


def create_event_bus(backend: str, redis_url: str) -> EventBus:
    if backend.lower() == "redis":
        try:
            return RedisStreamEventBus(redis_url)
        except Exception:
            return InMemoryEventBus()
    return InMemoryEventBus()
