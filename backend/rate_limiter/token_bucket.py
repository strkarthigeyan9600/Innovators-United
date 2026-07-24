import redis
import time
from fastapi import HTTPException

# Configure Redis connection (mocking with localhost for now)
redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)

class TokenBucketRateLimiter:
    def __init__(self, capacity: int, refill_rate: float):
        """
        capacity: Maximum burst capacity
        refill_rate: Tokens added per second
        """
        self.capacity = capacity
        self.refill_rate = refill_rate

    async def is_allowed(self, client_ip: str) -> bool:
        key = f"rate_limit:bucket:{client_ip}"
        now = time.time()
        
        try:
            # Get current bucket state
            bucket_data = redis_client.hgetall(key)
            
            if not bucket_data:
                # Initialize bucket
                redis_client.hset(key, mapping={"tokens": self.capacity - 1, "last_update": now})
                redis_client.expire(key, 60) # Cleanup after 60s
                return True
                
            tokens = float(bucket_data.get("tokens", self.capacity))
            last_update = float(bucket_data.get("last_update", now))
            
            # Calculate elapsed time and refill tokens
            elapsed = now - last_update
            new_tokens = min(self.capacity, tokens + (elapsed * self.refill_rate))
            
            if new_tokens >= 1:
                # Consume 1 token
                redis_client.hset(key, mapping={"tokens": new_tokens - 1, "last_update": now})
                return True
            else:
                # Rate limited
                return False
                
        except redis.ConnectionError:
            # Fallback if Redis is down - allow traffic (fail open)
            print("Warning: Redis connection failed, bypassing token bucket rate limit")
            return True
