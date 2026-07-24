import time

try:
    import redis
except Exception:  # pragma: no cover - optional dependency fallback
    redis = None


class TokenBucketRateLimiter:
    def __init__(self, capacity: int, refill_rate: float):
        """
        capacity: Maximum burst capacity
        refill_rate: Tokens added per second
        """
        self.capacity = capacity
        self.refill_rate = refill_rate
        self._buckets = {}
        self._redis_client = None

        if redis is not None:
            try:
                self._redis_client = redis.Redis(
                    host='localhost',
                    port=6379,
                    db=0,
                    decode_responses=True,
                    socket_connect_timeout=0.2,
                    socket_timeout=0.2,
                )
                self._redis_client.ping()
            except Exception:
                self._redis_client = None

    async def is_allowed(self, client_ip: str) -> bool:
        key = f"rate_limit:bucket:{client_ip}"
        now = time.time()

        if self._redis_client is not None:
            try:
                bucket_data = self._redis_client.hgetall(key)

                if not bucket_data:
                    self._redis_client.hset(key, mapping={"tokens": self.capacity - 1, "last_update": now})
                    self._redis_client.expire(key, 60)
                    return True

                tokens = float(bucket_data.get("tokens", self.capacity))
                last_update = float(bucket_data.get("last_update", now))

                elapsed = now - last_update
                new_tokens = min(self.capacity, tokens + (elapsed * self.refill_rate))

                if new_tokens >= 1:
                    self._redis_client.hset(key, mapping={"tokens": new_tokens - 1, "last_update": now})
                    return True
                return False
            except Exception:
                self._redis_client = None

        bucket = self._buckets.get(key)
        if bucket is None:
            self._buckets[key] = {"tokens": self.capacity - 1, "last_update": now}
            return True

        tokens = float(bucket.get("tokens", self.capacity))
        last_update = float(bucket.get("last_update", now))
        elapsed = now - last_update
        new_tokens = min(self.capacity, tokens + (elapsed * self.refill_rate))

        if new_tokens >= 1:
            bucket["tokens"] = new_tokens - 1
            bucket["last_update"] = now
            return True
        return False
