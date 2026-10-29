from security import AUTH_RATE_LIMITS, SlidingWindowRateLimiter


def test_rate_limiter_allows_attempts_up_to_limit() -> None:
    limiter = SlidingWindowRateLimiter({"/auth/login": (2, 60)})

    assert limiter.check("192.0.2.1", "/auth/login", now=10) == 0
    assert limiter.check("192.0.2.1", "/auth/login", now=11) == 0
    assert limiter.check("192.0.2.1", "/auth/login", now=12) == 58


def test_rate_limiter_resets_after_window_expires() -> None:
    limiter = SlidingWindowRateLimiter({"/auth/login": (1, 60)})

    assert limiter.check("192.0.2.1", "/auth/login", now=10) == 0
    assert limiter.check("192.0.2.1", "/auth/login", now=69) == 1
    assert limiter.check("192.0.2.1", "/auth/login", now=70) == 0


def test_rate_limiter_tracks_clients_and_endpoints_separately() -> None:
    limiter = SlidingWindowRateLimiter(AUTH_RATE_LIMITS)

    assert limiter.check("192.0.2.1", "/auth/login", now=10) == 0
    assert limiter.check("192.0.2.2", "/auth/login", now=10) == 0
    assert limiter.check("192.0.2.1", "/auth/register", now=10) == 0
