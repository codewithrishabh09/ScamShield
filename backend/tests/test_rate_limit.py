import pytest

from app.core.rate_limit import RateLimiter


class FakeRedis:
    def __init__(self):
        self.values = {}
        self.expirations = {}

    async def incr(self, key):
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    async def expire(self, key, seconds):
        self.expirations[key] = seconds
        return True


@pytest.mark.asyncio
async def test_rate_limiter_allows_requests_under_limit():
    redis = FakeRedis()

    limiter = RateLimiter(
        redis,
        limit=3,
        window_seconds=60,
    )

    assert await limiter.is_allowed("user-1") is True
    assert await limiter.is_allowed("user-1") is True
    assert await limiter.is_allowed("user-1") is True


@pytest.mark.asyncio
async def test_rate_limiter_blocks_request_over_limit():
    redis = FakeRedis()

    limiter = RateLimiter(
        redis,
        limit=2,
        window_seconds=60,
    )

    assert await limiter.is_allowed("user-1") is True
    assert await limiter.is_allowed("user-1") is True
    assert await limiter.is_allowed("user-1") is False