"""Thread-safe quota windows and lane scoring."""
from __future__ import annotations

import copy
import math
import threading
import time
from dataclasses import dataclass

_STALE_AFTER_S = 1800.0
_EXHAUSTED_HEADROOM = 0.05
_TIGHT_HEADROOM = 0.20


def _finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


@dataclass(frozen=True)
class QuotaWindow:
    service: str
    window: str
    used: float | None
    limit: float
    resets_at: float | None = None
    observed_at: float = 0.0
    confidence: str = "observed"

    def __post_init__(self):
        if not _finite(self.limit) or float(self.limit) <= 0:
            raise ValueError("invalid_quota_limit")
        if self.used is not None and (not _finite(self.used) or float(self.used) < 0):
            raise ValueError("invalid_quota_used")
        if not _finite(self.observed_at) or float(self.observed_at) < 0:
            raise ValueError("invalid_quota_observed_at")
        if self.resets_at is not None and (not _finite(self.resets_at) or float(self.resets_at) < 0):
            raise ValueError("invalid_quota_resets_at")

    def _raw_headroom(self):
        return min(1.0, max(0.0, (float(self.limit) - float(self.used)) / float(self.limit)))

    def headroom(self, now: float | None = None) -> float | None:
        current = time.time() if now is None else now
        if self.used is None or self.confidence == "unknown":
            return None
        if self.resets_at is not None and current >= self.resets_at:
            return None
        if self.observed_at <= 0:
            return None
        raw = self._raw_headroom()
        if current - self.observed_at > _STALE_AFTER_S:
            if self.resets_at is not None and current < self.resets_at and raw <= _EXHAUSTED_HEADROOM:
                return raw
            return None
        return raw

    def is_stale(self, now: float | None = None) -> bool:
        return self.headroom(now) is None


class QuotaTracker:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._windows: dict[tuple[str, str], QuotaWindow] = {}
        self._backoff_until: dict[str, float] = {}

    def record(self, window: QuotaWindow) -> None:
        with self._lock:
            self._windows[(window.service, window.window)] = window

    def record_rate_limit(self, service: str, backoff_s: float = 300.0, now: float | None = None, retry_after_s: float | None = None) -> None:
        value = retry_after_s if retry_after_s is not None else backoff_s
        if not _finite(value) or not (0 < float(value) <= 86400):
            raise ValueError("invalid_backoff_s")
        current = time.time() if now is None else float(now)
        if not math.isfinite(current):
            raise ValueError("invalid_now")
        with self._lock:
            existing_until = self._backoff_until.get(service, 0.0)
            self._backoff_until[service] = max(existing_until, current + float(value))

    def _effective_headroom(self, w: QuotaWindow, current: float):
        if w.resets_at is not None and current >= w.resets_at:
            return None
        head = w.headroom(current)
        if head is not None:
            return head
        if w.resets_at is not None and current < w.resets_at and w.used is not None and w.confidence != "unknown" and w.observed_at > 0:
            raw = w._raw_headroom()
            if raw <= _EXHAUSTED_HEADROOM:
                return raw
        return None

    def score_lane(self, service: str, now: float | None = None) -> dict:
        current = time.time() if now is None else float(now)
        with self._lock:
            windows = [w for (svc, _name), w in self._windows.items() if svc == service]
            backoff_until = self._backoff_until.get(service, 0.0)
            fresh = [h for w in windows if (h := self._effective_headroom(w, current)) is not None]
        min_headroom = min(fresh) if fresh else None
        if current < backoff_until:
            return {"service": service, "status": "exhausted", "min_headroom": min_headroom, "allow_dispatch": False, "reason": "rate_limit_backoff"}
        if min_headroom is None:
            return {"service": service, "status": "unknown", "min_headroom": None, "allow_dispatch": True, "reason": "quota_unknown"}
        if min_headroom <= _EXHAUSTED_HEADROOM:
            return {"service": service, "status": "exhausted", "min_headroom": min_headroom, "allow_dispatch": False, "reason": "quota_exhausted"}
        if min_headroom <= _TIGHT_HEADROOM:
            return {"service": service, "status": "tight", "min_headroom": min_headroom, "allow_dispatch": True, "reason": "quota_tight"}
        return {"service": service, "status": "ok", "min_headroom": min_headroom, "allow_dispatch": True, "reason": "quota_ok"}

    def snapshot(self, now: float | None = None) -> dict:
        current = time.time() if now is None else float(now)
        with self._lock:
            windows = sorted(self._windows.values(), key=lambda w: (w.service, w.window))
            services = sorted({w.service for w in windows} | set(self._backoff_until))
            entries = []
            for w in windows:
                head = self._effective_headroom(w, current) if not (w.resets_at is not None and current >= w.resets_at) else None
                if w.resets_at is not None and current >= w.resets_at:
                    head = None
                entries.append({"service": w.service, "window": w.window, "used": w.used, "limit": w.limit, "resets_at": w.resets_at, "observed_at": w.observed_at, "confidence": w.confidence, "headroom": head, "stale": head is None})
            scores = {svc: self.score_lane(svc, now=current) for svc in services}
            return copy.deepcopy({"generated_at": current, "services": scores, "lanes": scores, "windows": entries})
