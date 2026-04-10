from __future__ import annotations

import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, per_sec: int = 30):
        self.per_sec = per_sec
        self.events = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.time()
        q = self.events[key]
        while q and now - q[0] > 1.0:
            q.popleft()
        if len(q) >= self.per_sec:
            return False
        q.append(now)
        return True

    def reset(self, key: str | None = None):
        if key is None:
            self.events.clear()
            return
        self.events.pop(key, None)


class BudgetWindow:
    def __init__(self, capacity: float = 100.0, recharge_per_sec: float = 0.5):
        self.capacity = capacity
        self.recharge = recharge_per_sec
        self.state = {}

    def _ensure(self, key: str):
        if key not in self.state:
            self.state[key] = {"budget": self.capacity, "ts": time.time()}

    def peek_remaining(self, key: str) -> float:
        self._ensure(key)
        st = self.state[key]
        now = time.time()
        delta = max(0.0, now - st["ts"])
        return min(self.capacity, st["budget"] + delta * self.recharge)

    def consume(self, key: str, amount: float) -> bool:
        self._ensure(key)
        st = self.state[key]
        now = time.time()
        delta = max(0.0, now - st["ts"])
        st["budget"] = min(self.capacity, st["budget"] + delta * self.recharge)
        st["ts"] = now
        if st["budget"] < amount:
            return False
        st["budget"] -= amount
        return True

    def reset(self, key: str | None = None):
        if key is None:
            self.state.clear()
            return
        self.state.pop(key, None)
