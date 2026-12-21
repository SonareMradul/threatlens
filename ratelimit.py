"""Small in-memory sliding-window rate limiter (per worker process).

THREATLENS_RATE_LIMIT_PER_MIN sets the budget per user per minute (default 120, 0 disables).
Each submitted indicator costs one unit, so a batch of 100 uses 100 units.
"""
import threading
import time
from collections import defaultdict, deque

import config

WINDOW = 60.0
_hits: dict[str, deque] = defaultdict(deque)
_lock = threading.Lock()


def reset() -> None:
    with _lock:
        _hits.clear()


def check(key: str, cost: int = 1) -> int | None:
    """Returns None if allowed, otherwise the number of seconds to wait."""
    limit = config.RATE_LIMIT_PER_MIN
    if limit <= 0:
        return None
    now = time.monotonic()
    with _lock:
        q = _hits[key]
        while q and now - q[0] >= WINDOW:
            q.popleft()
        if len(q) + cost > limit:
            return max(1, int(WINDOW - (now - q[0])) + 1) if q else 1
        q.extend([now] * cost)
        return None
