from __future__ import annotations

import time
from collections import deque, defaultdict


class RateLimiter:
    def __init__(self):
        self.hits = defaultdict(deque)

    def allow(self, subject: str, action: str, qps: int) -> bool:
        key = f"{subject}:{action}"
        now = time.time()
        dq = self.hits[key]
        while dq and now - dq[0] > 1.0:
            dq.popleft()
        if len(dq) >= qps:
            return False
        dq.append(now)
        return True


class BudgetWindow:
    def __init__(self):
        self.used = defaultdict(float)
        self.window_start = defaultdict(lambda: time.time())
        self.window_sec = 24 * 3600

    def _roll(self, subject: str):
        now = time.time()
        if now - self.window_start[subject] > self.window_sec:
            self.window_start[subject] = now
            self.used[subject] = 0.0

    def consume(self, subject: str, amount: float, limit: float) -> bool:
        self._roll(subject)
        if self.used[subject] + amount > limit:
            return False
        self.used[subject] += amount
        return True

    def peek_remaining(self, subject: str, limit: float = 200.0) -> float:
        self._roll(subject)
        return max(0.0, limit - self.used[subject])
