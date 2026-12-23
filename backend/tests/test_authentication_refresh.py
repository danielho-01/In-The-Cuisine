import uuid
from unittest.mock import patch

import pytest

from app.models.user import User
from app.core.roles import UserRole
from app.core.security import hash_password, hash_token
from app.routers.auth import redis_client


TEST_PASSWORD = "SecurePassword123!"


# -----------------------------------------------------
# Fixtures
# -----------------------------------------------------

@pytest.fixture
def test_user(integration_db):
    email = f"testrefresh-{uuid.uuid4().hex}@example.com"

    user = User(
        name="Refresh Test User",
        email=email,
        hashed_password=hash_password(TEST_PASSWORD),
        role=UserRole.CUSTOMER,
    )

    integration_db.add(user)
    integration_db.commit()
    integration_db.refresh(user)

    return {
        "id": user.id,
        "email": email,
        "password": TEST_PASSWORD,
    }


@pytest.fixture
def client(integration_client):
    """
    Use the configured PostgreSQL test client.

    Mock login rate limiting only. Refresh-token
    storage and rotation still use real Redis.
    """

    with patch("app.routers.auth.check_rate_limit"):
        yield integration_client


@pytest.fixture
def track_refresh_tokens():
    """
    Track refresh tokens created during each test
    and remove their Redis entries afterwards.
    """

    tokens = []

    def track(token):
        if token:
            tokens.append(token)
        return token

    yield track

    for token in tokens:
        redis_client.delete(
            f"refresh_token:{hash_token(token)}"
        )


# -----------------------------------------------------
# Helper
# -----------------------------------------------------

def login_user(client, test_user, track_refresh_tokens):
    response = client.post(
        "/auth/login",
        json={
            "email": test_user["email"],
            "password": test_user["password"],
        },
    )

    track_refresh_tokens(
        response.cookies.get("refresh_token")
    )

    return response


# -----------------------------------------------------
# Test 1: Login sets refresh cookie
# -----------------------------------------------------

def test_login_sets_refresh_cookie(
    client,
    test_user,
    track_refresh_tokens,
):
    response = login_user(
        client,
        test_user,
        track_refresh_tokens,
    )

    assert response.status_code == 200, response.text

    data = response.json()

    assert "access_token" in data
    assert data["token_type"] == "bearer"

    refresh_cookie = response.cookies.get(
        "refresh_token"
    )

    assert refresh_cookie is not None

    set_cookie = response.headers.get(
        "set-cookie",
        ""
    ).lower()

    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie


# -----------------------------------------------------
# Test 2: Refresh token rotation
# -----------------------------------------------------

def test_refresh_token_rotation_success(
    client,
    test_user,
    track_refresh_tokens,
):
    # 1. Login
    login_response = login_user(
        client,
        test_user,
        track_refresh_tokens,
    )

    assert login_response.status_code == 200

    initial_token = login_response.cookies.get(
        "refresh_token"
    )

    assert initial_token is not None

    # 2. Rotate refresh token
    refresh_response = client.post(
        "/auth/refresh"
    )

    assert refresh_response.status_code == 200

    assert (
        "access_token"
        in refresh_response.json()
    )

    new_token = refresh_response.cookies.get(
        "refresh_token"
    )

    assert new_token is not None
    assert new_token != initial_token

    track_refresh_tokens(new_token)

    # 3. Reuse original token explicitly
    old_response = client.post(
        "/auth/refresh",
        headers={
            "Cookie": f"refresh_token={initial_token}"
        },
    )

    assert old_response.status_code == 401, (
        old_response.text
    )

    # 4. Verify rotated token still works
    valid_response = client.post(
        "/auth/refresh",
        headers={
            "Cookie": f"refresh_token={new_token}"
        },
    )

    assert valid_response.status_code == 200, (
        valid_response.text
    )

    track_refresh_tokens(
        valid_response.cookies.get("refresh_token")
    )

# -----------------------------------------------------
# Test 3: Invalid refresh token
# -----------------------------------------------------

def test_invalid_refresh_token_rejected(client):
    client.cookies.set(
        "refresh_token",
        "invalid_fake_token_string",
    )

    response = client.post(
        "/auth/refresh"
    )

    assert response.status_code == 401

    assert response.json()["detail"] == (
        "Invalid or expired refresh token"
    )


# -----------------------------------------------------
# Test 4: Missing refresh token
# -----------------------------------------------------

def test_missing_refresh_token_rejected(client):
    response = client.post(
        "/auth/refresh"
    )

    assert response.status_code == 401

    assert response.json()["detail"] == (
        "Refresh token missing"
    )


# -----------------------------------------------------
# Test 5: Logout revokes refresh token
# -----------------------------------------------------

def test_logout_revokes_refresh_token(
    client,
    test_user,
    track_refresh_tokens,
):
    login_response = login_user(
        client,
        test_user,
        track_refresh_tokens,
    )

    assert login_response.status_code == 200

    original_token = login_response.cookies.get(
        "refresh_token"
    )

    assert original_token is not None

    logout_response = client.post(
        "/auth/logout"
    )

    assert logout_response.status_code == 200

    assert logout_response.json()["message"] == (
        "Logged out successfully"
    )

    assert client.cookies.get(
        "refresh_token"
    ) is None

    # Attempt to reuse the revoked token.
    client.cookies.set(
        "refresh_token",
        original_token,
    )

    response = client.post(
        "/auth/refresh"
    )

    assert response.status_code == 401


# -----------------------------------------------------
# Test 6: Refresh after logout
# -----------------------------------------------------

def test_refresh_after_logout_without_cookie(
    client,
    test_user,
    track_refresh_tokens,
):
    login_response = login_user(
        client,
        test_user,
        track_refresh_tokens,
    )

    assert login_response.status_code == 200

    logout_response = client.post(
        "/auth/logout"
    )

    assert logout_response.status_code == 200

    response = client.post(
        "/auth/refresh"
    )

    assert response.status_code == 401

    assert response.json()["detail"] == (
        "Refresh token missing"
    )