# backend/app/core/rate_limit.py

"""
Redis-backed login rate limiting for In The Cuisine.

Responsibilities:
    - Limit login requests by IP address.
    - Limit login requests by normalized email.
    - Apply limits atomically using Redis Lua.
    - Return HTTP 429 when limits are exceeded.
    - Fail open when Redis is unavailable.

Redis connection management belongs to:
    app.core.redis

Authentication session management belongs to:
    app.services.auth_session
"""

import hashlib
import logging

import redis

from fastapi import (
    HTTPException,
    Request,
    status,
)

from app.core.redis import redis_client


logger = logging.getLogger(__name__)


# ============================================================
# Configuration
# ============================================================

MAX_LOGIN_ATTEMPTS = 5

WINDOW_SECONDS = 300


# ============================================================
# Atomic Redis rate-limiting script
# ============================================================

RATE_LIMIT_SCRIPT = """
local max_attempts = tonumber(ARGV[1])
local window = tonumber(ARGV[2])

local retry_after = 0

-- ----------------------------------------------------------
-- 1. Check all rate-limit keys before incrementing counters
-- ----------------------------------------------------------

for i = 1, #KEYS do
    local attempts = tonumber(redis.call("GET", KEYS[i]) or "0")

    if attempts >= max_attempts then
        local ttl = redis.call("TTL", KEYS[i])

        -- Repair keys that have lost their expiration
        if ttl == -1 then
            redis.call("EXPIRE", KEYS[i], window)
            ttl = window
        end

        if ttl > retry_after then
            retry_after = ttl
        end
    end
end


-- ----------------------------------------------------------
-- 2. Reject if either IP or email limit was exceeded
-- ----------------------------------------------------------

if retry_after > 0 then
    return retry_after
end

-- ----------------------------------------------------------
-- 3. Increment counters atomically
-- ----------------------------------------------------------

for i = 1, #KEYS do
    local attempts = redis.call("INCR", KEYS[i])

    if attempts == 1 then
        redis.call("EXPIRE", KEYS[i], window)
    end
end

return 0

"""


# ============================================================
# Login rate-limiting dependency
# ============================================================

def check_rate_limit(
    request: Request,
    identifier: str | None = None,
) -> None:
    """
    Apply login rate limiting.

    Policy:
        - Maximum five requests per five-minute window.
        - Limit by client IP address.
        - Additionally limit by normalized email.
        - Reject when either limit is exceeded.
        - Return HTTP 429 with Retry-After.
        - Fail open if Redis is unavailable.

    Email addresses are hashed before inclusion in Redis keys.
    """

    # --------------------------------------------------------
    # 1. Determine client IP address
    # --------------------------------------------------------

    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    # --------------------------------------------------------
    # 2. Build IP rate-limit key
    # --------------------------------------------------------

    keys = [
        f"rate_limit:login:ip:{client_ip}"
    ]

    # --------------------------------------------------------
    # 3. Build email rate-limit key
    # --------------------------------------------------------

    if identifier:

        normalized_email = (
            identifier.strip().lower()
        )

        if normalized_email:

            email_hash = hashlib.sha256(
                normalized_email.encode("utf-8")
            ).hexdigest()

            keys.append(
                f"rate_limit:login:email:{email_hash}"
            )

    # --------------------------------------------------------
    # 4. Execute atomic Redis script
    # --------------------------------------------------------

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

        # Preserve the existing fail-open policy.
        return

    # --------------------------------------------------------
    # 5. Reject requests exceeding either limit
    # --------------------------------------------------------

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