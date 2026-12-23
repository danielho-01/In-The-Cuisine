import os
import redis
from fastapi import HTTPException, Request, status

# Initialize Redis client using environment configuration
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True)

MAX_LOGIN_ATTEMPTS = 5
WINDOW_SECONDS = 300  # 5 minutes


def check_rate_limit(request: Request, identifier: str = None) -> None:
    """
    Checks if the client or email has exceeded the login attempt threshold in Redis.
    Raises HTTP 429 Too Many Requests if the limit is breached.
    """
    client_ip = request.client.host if request.client else "unknown"
    rate_key = f"rate_limit:login:{identifier or client_ip}"

    try:
        current_attempts = redis_client.get(rate_key)

        if current_attempts and int(current_attempts) >= MAX_LOGIN_ATTEMPTS:
            ttl = redis_client.ttl(rate_key)
            retry_after = ttl if ttl > 0 else WINDOW_SECONDS
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        # Increment attempt counter or set with expiration window
        pipe = redis_client.pipeline()
        pipe.incr(rate_key, 1)
        if not current_attempts:
            pipe.expire(rate_key, WINDOW_SECONDS)
        pipe.execute()

    except redis.RedisError:
        # Fail open if Redis is unreachable, allowing authentication requests to proceed
        pass