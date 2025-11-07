import time
from typing import Dict

class RateLimiter:
    def __init__(self, max_requests: int, window_seconds: int, lockout_threshold: int = 5, lockout_seconds: int = 300):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.lockout_threshold = lockout_threshold
        self.lockout_seconds = lockout_seconds
        self.tries: Dict[str, list] = {}
        self.locked_until: Dict[str, float] = {}

    def is_locked(self, user: str) -> bool:
        until = self.locked_until.get(user, 0)
        return time.time() < until

    def record_attempt(self, user: str) -> None:
        now = time.time()
        arr = self.tries.setdefault(user, [])
        arr.append(now)
        cutoff = now - self.window_seconds
        while arr and arr[0] < cutoff:
            arr.pop(0)
        if len(arr) >= self.lockout_threshold:
            self.locked_until[user] = now + self.lockout_seconds

    def allowed(self, user: str) -> bool:
        if self.is_locked(user):
            return False
        arr = self.tries.get(user, [])
        now = time.time()
        cutoff = now - self.window_seconds
        arr = [t for t in arr if t >= cutoff]
        return len(arr) < self.max_requests
