import time

from redis.asyncio import Redis


class RateLimiter:
    def __init__(
        self,
        redis: Redis,
        *,
        limit: int,
        window_seconds: int,
    ):
        self.redis = redis
        self.limit = limit
        self.window_seconds = window_seconds

    async def is_allowed(
        self,
        key: str,
    ) -> bool:
        now = int(time.time())

        window_key = (
            f"scamshield:rate:{key}:{now // self.window_seconds}"
        )

        count = await self.redis.incr(window_key)

        if count == 1:
            await self.redis.expire(
                window_key,
                self.window_seconds,
            )

        return count <= self.limit