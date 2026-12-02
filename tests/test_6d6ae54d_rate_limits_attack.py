import unittest

from sov_agent_lite.rate_limits import CallerLimit
from sov_agent_lite.rate_limits import CallerRateLimiter
from sov_agent_lite.rate_limits import RateLimitExceeded


class _FakeClock:
    def __init__(self, start=1000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, delta_s):
        self.now += float(delta_s)


class RateLimitsAttackTests(unittest.TestCase):
    def test_unconfigured_caller_refused_fail_closed(self):
        clock = _FakeClock()
        limit = CallerLimit(max_calls_per_window=5, window_s=60.0, max_concurrent=2)
        limiter = CallerRateLimiter({"alice": limit}, clock=clock)
        with self.assertRaises(PermissionError):
            limiter.acquire("mallory")
        empty = CallerRateLimiter({}, default_limit=None, clock=clock)
        with self.assertRaises(PermissionError):
            empty.acquire("alice")
        lease = limiter.acquire("alice")
        lease.release()

    def test_configured_caller_with_default_limit_allowed(self):
        clock = _FakeClock()
        limit = CallerLimit(max_calls_per_window=5, window_s=60.0, max_concurrent=2)
        limiter = CallerRateLimiter({}, default_limit=limit, clock=clock)
        lease = limiter.acquire("bob")
        self.assertIsNotNone(lease)
        second = limiter.acquire("bob")
        self.assertIsNotNone(second)
        with self.assertRaises(RateLimitExceeded) as ctx:
            limiter.acquire("bob")
        self.assertEqual(ctx.exception.reason, "concurrency_cap")
        self.assertGreater(ctx.exception.retry_after_s, 0.0)
        second.release()
        lease.release()
        third = limiter.acquire("bob")
        self.assertIsNotNone(third)
        third.release()

    def test_concurrency_cap_raises_rate_limit_exceeded(self):
        clock = _FakeClock()
        limit = CallerLimit(max_calls_per_window=10, window_s=60.0, max_concurrent=1)
        limiter = CallerRateLimiter({"alice": limit}, clock=clock)
        lease = limiter.acquire("alice")
        with self.assertRaises(RateLimitExceeded) as ctx:
            limiter.acquire("alice")
        self.assertEqual(ctx.exception.reason, "concurrency_cap")
        self.assertGreater(ctx.exception.retry_after_s, 0.0)
        lease.release()
        second = limiter.acquire("alice")
        second.release()

    def test_sliding_window_rate_cap_raises_with_retry_after(self):
        clock = _FakeClock()
        limit = CallerLimit(max_calls_per_window=2, window_s=60.0, max_concurrent=10)
        limiter = CallerRateLimiter({"alice": limit}, clock=clock)
        first = limiter.acquire("alice")
        first.release()
        second = limiter.acquire("alice")
        second.release()
        with self.assertRaises(RateLimitExceeded) as ctx:
            limiter.acquire("alice")
        self.assertEqual(ctx.exception.reason, "rate_cap")
        self.assertGreater(ctx.exception.retry_after_s, 0.0)

    def test_advancing_clock_prunes_window_and_allows_next_call(self):
        clock = _FakeClock()
        limit = CallerLimit(max_calls_per_window=2, window_s=60.0, max_concurrent=10)
        limiter = CallerRateLimiter({"alice": limit}, clock=clock)
        first = limiter.acquire("alice")
        first.release()
        second = limiter.acquire("alice")
        second.release()
        with self.assertRaises(RateLimitExceeded) as ctx:
            limiter.acquire("alice")
        self.assertEqual(ctx.exception.reason, "rate_cap")
        clock.advance(61.0)
        third = limiter.acquire("alice")
        third.release()
        fourth = limiter.acquire("alice")
        fourth.release()

    def test_double_release_is_idempotent(self):
        clock = _FakeClock()
        limit = CallerLimit(max_calls_per_window=10, window_s=60.0, max_concurrent=1)
        limiter = CallerRateLimiter({"alice": limit}, clock=clock)
        lease = limiter.acquire("alice")
        lease.release()
        lease.release()
        second = limiter.acquire("alice")
        with self.assertRaises(RateLimitExceeded) as ctx:
            limiter.acquire("alice")
        self.assertEqual(ctx.exception.reason, "concurrency_cap")
        second.release()
        second.release()
        third = limiter.acquire("alice")
        third.release()

    def test_lease_context_manager_releases(self):
        clock = _FakeClock()
        limit = CallerLimit(max_calls_per_window=10, window_s=60.0, max_concurrent=1)
        limiter = CallerRateLimiter({"alice": limit}, clock=clock)
        with limiter.acquire("alice"):
            with self.assertRaises(RateLimitExceeded) as ctx:
                limiter.acquire("alice")
            self.assertEqual(ctx.exception.reason, "concurrency_cap")
        lease = limiter.acquire("alice")
        lease.release()


if __name__ == "__main__":
    unittest.main()
