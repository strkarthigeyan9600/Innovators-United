import time

class AdaptiveConcurrencyLimiter:
    def __init__(self, initial_concurrency: int = 50, target_latency: float = 0.05):
        """
        Implementation of TCP Vegas AIMD (Additive Increase Multiplicative Decrease)
        for API concurrency limiting.
        """
        self.current_concurrency = initial_concurrency
        self.target_latency = target_latency
        self.active_requests = 0
        self.latency_samples = []

    def acquire(self) -> bool:
        if self.active_requests >= self.current_concurrency:
            return False
        self.active_requests += 1
        return True

    def release(self, latency: float):
        self.active_requests = max(0, self.active_requests - 1)
        self.latency_samples.append(latency)
        
        # Adjust limits every 10 samples
        if len(self.latency_samples) >= 10:
            avg_latency = sum(self.latency_samples) / len(self.latency_samples)
            self._adjust_limit(avg_latency)
            self.latency_samples = []

    def _adjust_limit(self, avg_latency: float):
        if avg_latency < self.target_latency:
            # Additive Increase
            self.current_concurrency += 2
        else:
            # Multiplicative Decrease
            self.current_concurrency = max(10, int(self.current_concurrency * 0.8))
