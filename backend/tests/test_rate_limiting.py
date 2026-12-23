import hashlib
import logging
from unittest.mock import patch

import pytest
import redis

from fastapi import HTTPException, Request
from fastapi.testclient import TestClient

from app.main import app
from app.core.rate_limit import (
    check_rate_limit,
    MAX_LOGIN_ATTEMPTS,
    WINDOW_SECONDS,
    RATE_LIMIT_SCRIPT,
)


client = TestClient(app)

TEST_EMAIL = "customer@example.com"
TEST_IP = "127.0.0.1"


# -----------------------------------------------------
# Fixtures
# -----------------------------------------------------

@pytest.fixture
def mock_request():
    """
    Create a mock HTTP request with a known client IP.
    """
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/auth/login",
            "headers": [],
            "client": (TEST_IP, 12345),
        }
    )


# -----------------------------------------------------
# Test 1: Login returns HTTP 429 when limit exceeded
# -----------------------------------------------------

@patch("app.core.rate_limit.redis_client")
def test_login_returns_429_when_rate_limit_exceeded(
    mock_redis,
):
    mock_redis.eval.return_value = 240

    response = client.post(
        "/auth/login",
        json={
            "email": TEST_EMAIL,
            "password": "Password123!",
        },
    )

    assert response.status_code == 429

    assert response.json()["detail"] == (
        "Too many login attempts. "
        "Please try again later."
    )

    assert response.headers["Retry-After"] == "240"

    mock_redis.eval.assert_called_once()


# -----------------------------------------------------
# Test 2: Requests within permitted limit
# -----------------------------------------------------

@patch("app.core.rate_limit.redis_client")
def test_login_within_permitted_limit(
    mock_redis,
    mock_request,
):
    mock_redis.eval.return_value = 0

    result = check_rate_limit(
        request=mock_request,
        identifier=TEST_EMAIL,
    )

    assert result is None

    mock_redis.eval.assert_called_once()


# -----------------------------------------------------
# Test 3: Redis connection failure (fail-open)
# -----------------------------------------------------

@patch("app.core.rate_limit.redis_client")
def test_rate_limit_redis_failure_fails_open(
    mock_redis,
    mock_request,
    caplog,
):
    mock_redis.eval.side_effect = redis.RedisError(
        "Connection refused"
    )

    with caplog.at_level(logging.WARNING):
        result = check_rate_limit(
            request=mock_request,
            identifier=TEST_EMAIL,
        )

    assert result is None

    assert (
        "Redis unavailable. Login rate limiting skipped."
        in caplog.text
    )

    mock_redis.eval.assert_called_once()


# -----------------------------------------------------
# Test 4: Requests permitted after rate-limit reset
# -----------------------------------------------------

@patch("app.core.rate_limit.redis_client")
def test_rate_limit_allows_request_after_reset(
    mock_redis,
    mock_request,
):
    """
    Simulate Redis first blocking a request and
    subsequently allowing it again.

    Actual Redis TTL expiration requires an
    integration test.
    """

    mock_redis.eval.side_effect = [120, 0]

    # First request: blocked
    with pytest.raises(HTTPException) as exc_info:
        check_rate_limit(
            request=mock_request,
            identifier=TEST_EMAIL,
        )

    assert exc_info.value.status_code == 429

    assert (
        exc_info.value.headers["Retry-After"]
        == "120"
    )

    # Second request: permitted after simulated reset
    result = check_rate_limit(
        request=mock_request,
        identifier=TEST_EMAIL,
    )

    assert result is None

    assert mock_redis.eval.call_count == 2


# -----------------------------------------------------
# Test 5: IP-based rate limiting
# -----------------------------------------------------

@patch("app.core.rate_limit.redis_client")
def test_ip_based_rate_limiting(
    mock_redis,
    mock_request,
):
    mock_redis.eval.return_value = 180

    with pytest.raises(HTTPException) as exc_info:
        check_rate_limit(
            request=mock_request,
            identifier=TEST_EMAIL,
        )

    assert exc_info.value.status_code == 429

    assert (
        exc_info.value.headers["Retry-After"]
        == "180"
    )

    mock_redis.eval.assert_called_once()

    args = mock_redis.eval.call_args.args

    redis_keys = args[2:4]

    expected_ip_key = (
        f"rate_limit:login:ip:{TEST_IP}"
    )

    assert expected_ip_key in redis_keys


# -----------------------------------------------------
# Test 6: Email hash-based rate limiting
# -----------------------------------------------------

@patch("app.core.rate_limit.redis_client")
def test_email_hash_based_rate_limiting(
    mock_redis,
    mock_request,
):
    mock_redis.eval.return_value = 300

    email = "Target-Account@Example.com"

    with pytest.raises(HTTPException) as exc_info:
        check_rate_limit(
            request=mock_request,
            identifier=email,
        )

    assert exc_info.value.status_code == 429

    assert (
        exc_info.value.headers["Retry-After"]
        == "300"
    )

    normalized_email = email.strip().lower()

    expected_hash = hashlib.sha256(
        normalized_email.encode("utf-8")
    ).hexdigest()

    args = mock_redis.eval.call_args.args

    redis_keys = args[2:4]

    expected_email_key = (
        f"rate_limit:login:email:{expected_hash}"
    )

    assert expected_email_key in redis_keys

    # Verify raw email is not used in Redis keys
    assert all(
        normalized_email not in key
        for key in redis_keys
    )


# -----------------------------------------------------
# Test 7: Lua script invocation
# -----------------------------------------------------

@patch("app.core.rate_limit.redis_client")
def test_rate_limit_uses_atomic_lua_script(
    mock_redis,
    mock_request,
):
    """
    Verify that the application submits the
    configured Lua script to Redis.

    Actual concurrency safety requires testing
    against a running Redis instance.
    """

    mock_redis.eval.return_value = 0

    check_rate_limit(
        request=mock_request,
        identifier=TEST_EMAIL,
    )

    mock_redis.eval.assert_called_once()

    args = mock_redis.eval.call_args.args

    # Verify correct Lua script
    assert args[0] == RATE_LIMIT_SCRIPT

    # Verify two rate-limit keys
    assert args[1] == 2

    # Verify policy configuration
    assert args[4] == MAX_LOGIN_ATTEMPTS
    assert args[5] == WINDOW_SECONDS

    # Verify script contains Redis counter operations
    assert 'redis.call("GET"' in RATE_LIMIT_SCRIPT
    assert 'redis.call("INCR"' in RATE_LIMIT_SCRIPT
    assert 'redis.call("EXPIRE"' in RATE_LIMIT_SCRIPT