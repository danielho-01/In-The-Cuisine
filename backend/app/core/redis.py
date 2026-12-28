# backend/app/core/redis.py

"""
Centralized Redis connection configuration for In The Cuisine.

Responsibilities:
    - Load Redis configuration.
    - Create a reusable Redis client.
    - Configure connection timeouts.
    - Provide a shared Redis connection pool.

Used by:
    - app.core.rate_limit
    - app.services.auth_session
    - app.routers.auth
    - app.routers.social_auth

This module does not:
    - Implement rate limiting.
    - Generate authentication tokens.
    - Store or rotate refresh tokens.
    - Handle HTTP requests.
"""

import logging
import os

import redis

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
# Shared Redis client
# ============================================================

redis_client = redis.Redis.from_url(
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
    """
    Check whether Redis is reachable.

    Returns:
        True if Redis responds to PING.
        False if Redis is unavailable.

    This function does not raise Redis connection errors.
    """

    try:
        return bool(
            redis_client.ping()
        )

    except redis.RedisError:
        logger.warning(
            "Redis health check failed",
            exc_info=True,
        )

        return False


# ============================================================
# Redis connection cleanup
# ============================================================

def close_redis_connection() -> None:
    """
    Close the shared Redis client's connection pool.

    Intended for application shutdown.
    """

    try:
        redis_client.close()

    except redis.RedisError:
        logger.exception(
            "Failed to close Redis connection"
        )