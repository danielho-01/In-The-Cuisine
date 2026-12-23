import hashlib
import logging
import os

import redis
from fastapi import (
    HTTPException, 
    Request, 
    status,
)

logger = logging.getLogger(__name__)

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0",
)

redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=2,
    socket_timeout=2,
)

MAX_LOGIN_ATTEMPTS = 5
WINDOW_SECONDS = 300


RATE_LIMIT_SCRIPT = """
local max_attempts = tonumber(ARGV[1])
local window = tonumber(ARGV[2])

local retry_after = 0

for i = 1, #KEYS do
    local attempts = tonumber(redis.call("GET", KEYS[i]) or "0")

    if attempts >= max_attempts then
        local ttl = redis.call("TTL", KEYS[i])

        if ttl > retry_after then
            retry_after = ttl
        end
    end
end

if retry_after > 0 then
    return retry_after
end

for i = 1, #KEYS do
    local attempts = redis.call("INCR", KEYS[i])

    if attempts == 1 then
        redis.call("EXPIRE", KEYS[i], window)
    end
end

return 0
"""


def check_rate_limit(
    request: Request,
    identifier: str | None = None,
) -> None:
    """
    Limit login requests by IP address and optionally email.

    Policy:
    - Maximum five requests per five-minute window.
    - Enforce both IP and email limits.
    - Return HTTP 429 when either limit is exceeded.
    - Fail open if Redis is unavailable.
    """

    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    keys = [
        f"rate_limit:login:ip:{client_ip}"
    ]

    if identifier:
        normalized_email = identifier.strip().lower()

        email_hash = hashlib.sha256(
            normalized_email.encode("utf-8")
        ).hexdigest()

        keys.append(
            f"rate_limit:login:email:{email_hash}"
        )

    try:
        retry_after = redis_client.eval(
            RATE_LIMIT_SCRIPT,
            len(keys),
            *keys,
            MAX_LOGIN_ATTEMPTS,
            WINDOW_SECONDS,
        )

    except redis.RedisError:
        logger.warning(
            "Redis unavailable. Login rate limiting skipped.",
            exc_info=True,
        )
        return

    if int(retry_after) > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Too many login attempts. "
                "Please try again later."
            ),
            headers={
                "Retry-After": str(retry_after)
            },
        )