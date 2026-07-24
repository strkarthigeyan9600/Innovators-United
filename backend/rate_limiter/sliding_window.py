import redis
import time
from fastapi import HTTPException

# Configure Redis connection (mocking with localhost for now)
redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)

class SlidingWindowRateLimiter:
    def __init__(self, limit: int, window_size: int):
        """
        limit: Max requests allowed in the window
        window_size: Time window in seconds
        """
        self.limit = limit
        self.window_size = window_size

    async def is_allowed(self, client_ip: str) -> bool:
        key = f"rate_limit:sliding:{client_ip}"
        now = time.time()
        window_start = now - self.window_size
        
        try:
            # Remove outdated requests from sorted set
            redis_client.zremrangebyscore(key, '-inf', window_start)
            
            # Count current requests in window
            request_count = redis_client.zcard(key)
            
            if request_count < self.limit:
                # Add current request (score=time, value=time to be unique)
                redis_client.zadd(key, {str(now): now})
                redis_client.expire(key, self.window_size)
                return True
            else:
                return False
                
        except redis.ConnectionError:
            # Fallback if Redis is down
            print("Warning: Redis connection failed, bypassing sliding window rate limit")
            return True
