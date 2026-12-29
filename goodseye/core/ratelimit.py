"""Rate limiter async (token bucket) dan proteksi brute-force login."""
from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass, field


class RateLimiter:
    """Token bucket async. ``rate`` = request per detik, ``burst`` = kapasitas token."""

    def __init__(self, rate: float = 2.0, burst: int | None = None, jitter: float = 0.0):
        self.rate = max(float(rate), 0.01)
        self.burst = max(1, int(burst if burst is not None else max(1, round(self.rate))))
        self.jitter = max(0.0, float(jitter))
        self._tokens = float(self.burst)
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: float = 1.0) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                elapsed = now - self._updated
                self._updated = now
                self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    break
                wait = (tokens - self._tokens) / self.rate
                await asyncio.sleep(min(max(wait, 0.005), 5.0))
            if self.jitter:
                await asyncio.sleep(random.uniform(0.0, self.jitter))


@dataclass
class _Bucket:
    failures: list[float] = field(default_factory=list)
    locked_until: float = 0.0


class LoginGuard:
    """Batasi percobaan login gagal per (ip, username).

    Default: 5 percobaan gagal dalam 15 menit → lockout 15 menit.
    """

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: float = 900.0,
        lockout_seconds: float = 900.0,
        clock=time.time,
    ):
        self.max_attempts = int(max_attempts)
        self.window = float(window_seconds)
        self.lockout = float(lockout_seconds)
        self._clock = clock
        self._buckets: dict[tuple[str, str], _Bucket] = {}

    def _key(self, ip: str, username: str) -> tuple[str, str]:
        return ((ip or "").strip().lower(), (username or "").strip().lower())

    def check(self, ip: str, username: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        bucket = self._buckets.get(self._key(ip, username))
        if not bucket:
            return True, 0
        now = self._clock()
        if bucket.locked_until > now:
            return False, max(1, int(round(bucket.locked_until - now)))
        if bucket.locked_until and bucket.locked_until <= now:
            bucket.locked_until = 0.0
            bucket.failures.clear()
        return True, 0

    def record_failure(self, ip: str, username: str) -> tuple[bool, int]:
        """Catat kegagalan. Return (locked_now, retry_after_seconds)."""
        key = self._key(ip, username)
        bucket = self._buckets.setdefault(key, _Bucket())
        now = self._clock()
        bucket.failures = [t for t in bucket.failures if now - t <= self.window]
        bucket.failures.append(now)
        if len(bucket.failures) >= self.max_attempts:
            bucket.locked_until = now + self.lockout
            bucket.failures.clear()
            return True, int(self.lockout)
        return False, 0

    def record_success(self, ip: str, username: str) -> None:
        self._buckets.pop(self._key(ip, username), None)

    def remaining(self, ip: str, username: str) -> int:
        bucket = self._buckets.get(self._key(ip, username))
        if not bucket:
            return self.max_attempts
        now = self._clock()
        recent = [t for t in bucket.failures if now - t <= self.window]
        return max(0, self.max_attempts - len(recent))

    def reset(self) -> None:
        self._buckets.clear()
