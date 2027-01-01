# backend/app/core/redis.py

"""
Centralized Redis connection configuration for In The Cuisine.

Responsibilities:
- Load Redis configuration.
- Create reusable sync and async Redis clients.
- Configure connection timeouts.
- Provide connection health checks and cleanup.

Used by:
- app.core.rate_limit
- app.services.auth_session
- app.routers.auth
- app.routers.social_auth
"""

import logging
import os

import redis
import redis.asyncio as aioredis
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

# ============================================================
# Environment configuration
# ============================================================

load_dotenv()

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0",
)

# ============================================================
# Connection configuration
# ============================================================

REDIS_CONNECT_TIMEOUT = 2
REDIS_SOCKET_TIMEOUT = 2
REDIS_HEALTH_CHECK_INTERVAL = 30

# ============================================================
# Shared Redis clients (Sync & Async)
# ============================================================

# Synchronous client (for standard sync workers/middleware)
redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=REDIS_CONNECT_TIMEOUT,
    socket_timeout=REDIS_SOCKET_TIMEOUT,
    health_check_interval=REDIS_HEALTH_CHECK_INTERVAL,
)

# Asynchronous client (required for FastAPI async routes and OAuthFlowService)
async_redis_client = aioredis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=REDIS_CONNECT_TIMEOUT,
    socket_timeout=REDIS_SOCKET_TIMEOUT,
    health_check_interval=REDIS_HEALTH_CHECK_INTERVAL,
)


# ============================================================
# Redis health check
# ============================================================


def redis_health_check() -> bool:
    """Check whether sync Redis is reachable."""
    try:
        return bool(redis_client.ping())
    except redis.RedisError:
        logger.warning("Redis health check failed", exc_info=True)
        return False


async def async_redis_health_check() -> bool:
    """Check whether async Redis is reachable."""
    try:
        return bool(await async_redis_client.ping())
    except redis.RedisError:
        logger.warning("Async Redis health check failed", exc_info=True)
        return False


# ============================================================
# Redis connection cleanup
# ============================================================


def close_redis_connection() -> None:
    """Close synchronous Redis connection pool."""
    try:
        redis_client.close()
    except redis.RedisError:
        logger.exception("Failed to close sync Redis connection")


async def close_async_redis_connection() -> None:
    """Close asynchronous Redis connection pool."""
    try:
        await async_redis_client.close()
    except redis.RedisError:
        logger.exception("Failed to close async Redis connection")
