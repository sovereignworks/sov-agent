from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from numbers import Real


@dataclass(frozen=True)
class CallerLimit:
    max_calls_per_window: int
    window_s: float
    max_concurrent: int

    def __post_init__(self) -> None:
        for value in (self.max_calls_per_window, self.max_concurrent):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError("invalid_caller_limit")
        if isinstance(self.window_s, bool) or not isinstance(self.window_s, Real):
            raise ValueError("invalid_caller_limit")
        try:
            window = float(self.window_s)
        except (OverflowError, TypeError, ValueError):
            raise ValueError("invalid_caller_limit") from None
        if not math.isfinite(window) or window <= 0:
            raise ValueError("invalid_caller_limit")
        object.__setattr__(self, "window_s", window)


class RateLimitExceeded(Exception):
    def __init__(self, *, reason: str, retry_after_s: float) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retry_after_s = retry_after_s


@dataclass
class _CallerState:
    timestamps: deque[float] = field(default_factory=deque)
    in_flight: int = 0


class RateLimitLease:
    def __init__(self, limiter: CallerRateLimiter, state: _CallerState) -> None:
        self._limiter = limiter
        self._state = state
        self._released = False

    def release(self) -> None:
        with self._limiter._lock:
            if self._released:
                return
            self._state.in_flight = max(0, self._state.in_flight - 1)
            self._released = True

    def __enter__(self) -> RateLimitLease:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        self.release()
        return False


class CallerRateLimiter:
    def __init__(
        self,
        limits: Mapping[str, CallerLimit] | None = None,
        *,
        default_limit: CallerLimit | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limits = dict(limits) if limits is not None else {}
        for caller, limit in self._limits.items():
            if not isinstance(caller, str) or not isinstance(limit, CallerLimit):
                raise ValueError("invalid_caller_limit")
        if default_limit is not None and not isinstance(default_limit, CallerLimit):
            raise ValueError("invalid_caller_limit")
        if not callable(clock):
            raise TypeError("clock_must_be_callable")
        self._default_limit = default_limit
        self._clock = clock
        self._lock = threading.Lock()
        self._states: dict[str, _CallerState] = {}

    def acquire(self, caller: str) -> RateLimitLease:
        if not isinstance(caller, str):
            raise TypeError("caller_must_be_string")
        with self._lock:
            limit = self._limits.get(caller, self._default_limit)
            if limit is None:
                raise PermissionError("caller_limit_not_configured")
            now = float(self._clock())
            if not math.isfinite(now):
                raise ValueError("invalid_clock_value")
            state = self._states.setdefault(caller, _CallerState())
            cutoff = now - limit.window_s
            while state.timestamps and state.timestamps[0] <= cutoff:
                state.timestamps.popleft()
            if state.in_flight >= limit.max_concurrent:
                raise RateLimitExceeded(
                    reason="concurrency_cap", retry_after_s=1.0
                )
            if len(state.timestamps) >= limit.max_calls_per_window:
                retry_after = max(0.1, state.timestamps[0] + limit.window_s - now)
                raise RateLimitExceeded(
                    reason="rate_cap", retry_after_s=retry_after
                )
            lease = RateLimitLease(self, state)
            state.timestamps.append(now)
            state.in_flight += 1
            return lease
