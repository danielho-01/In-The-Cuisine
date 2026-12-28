import os

# Configure a test-only secret before importing the application.
# An existing JWT_SECRET_KEY is preserved.
os.environ.setdefault(
    "JWT_SECRET_KEY",
    "itc-test-only-secret-not-for-production-1234567890",
)

from datetime import (
    datetime,
    timedelta,
    timezone,
)
from types import SimpleNamespace
from unittest.mock import MagicMock

import jwt
import pytest

from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.core.security import (
    SECRET_KEY,
    ALGORITHM,
    create_access_token,
    hash_password,
)


# -----------------------------------------------------
# Fixtures
# -----------------------------------------------------

@pytest.fixture
def mock_db():
    """
    Mock the database session.

    No real database queries are executed.
    """
    return MagicMock()


@pytest.fixture
def client(mock_db):
    """
    Replace the application's database dependency
    with a mocked session.
    """

    def override_get_db():
        yield mock_db

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)


@pytest.fixture
def test_user():
    """
    Create a fake user compatible with the
    existing UserResponse schema.
    """

    return SimpleNamespace(
        id=1,
        name="Test Customer",
        phone_number="+442083661177",
        email="customer@example.com",
        hashed_password=hash_password(
            "CorrectPassword123!"
        ),
        role=0,
        created_at=datetime.now(timezone.utc),
        deleted_at=None,
    )


def mock_user_query(mock_db, user):
    """
    Configure the mocked database to return
    a particular user or None.
    """

    mock_db.query.return_value.filter.return_value.first.return_value = user


def bearer_header(token):
    return {
        "Authorization": f"Bearer {token}"
    }


# -----------------------------------------------------
# Test 1: Missing access token
# -----------------------------------------------------

def test_me_without_token_returns_401(client):

    response = client.get("/auth/me")

    assert response.status_code == 401
    assert response.json()["detail"] == (
        "Invalid or expired authentication token"
    )


# -----------------------------------------------------
# Test 2: Invalid access token
# -----------------------------------------------------

def test_me_with_invalid_token_returns_401(client):

    response = client.get(
        "/auth/me",
        headers=bearer_header("invalid.jwt.token"),
    )

    assert response.status_code == 401


# -----------------------------------------------------
# Test 3: Expired access token
# -----------------------------------------------------

def test_me_with_expired_token_returns_401(client):

    expired_at = (
        datetime.now(timezone.utc)
        - timedelta(minutes=5)
    )

    expired_token = jwt.encode(
        {
            "sub": "1",
            "exp": expired_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    response = client.get(
        "/auth/me",
        headers=bearer_header(expired_token),
    )

    assert response.status_code == 401


# -----------------------------------------------------
# Test 4: User no longer available
# -----------------------------------------------------

def test_me_with_nonexistent_user_returns_401(
    client,
    mock_db,
):

    mock_user_query(mock_db, None)

    token = create_access_token(user_id=9999)

    response = client.get(
        "/auth/me",
        headers=bearer_header(token),
    )

    assert response.status_code == 401


# -----------------------------------------------------
# Test 5: Incorrect password
# -----------------------------------------------------

def test_login_with_incorrect_password_returns_401(
    client,
    mock_db,
    test_user,
    bypass_login_rate_limit,
):
    mock_user_query(mock_db, test_user)

    response = client.post(
        "/auth/login",
        json={
            "email": "customer@example.com",
            "password": "WrongPassword123!",
        },
    )

    assert response.status_code == 401

    assert response.json()["detail"] == (
        "Invalid credentials"
    )


# -----------------------------------------------------
# Test 6: Nonexistent email
# -----------------------------------------------------

def test_login_with_unknown_email_returns_401(
    client,
    mock_db,
    bypass_login_rate_limit,
):

    mock_user_query(mock_db, None)

    response = client.post(
        "/auth/login",
        json={
            "email": "unknown@example.com",
            "password": "Password123!",
        },
    )

    assert response.status_code == 401


# -----------------------------------------------------
# Test 7: SSO-only account
# -----------------------------------------------------

def test_sso_user_cannot_login_with_password(
    client,
    mock_db,
    test_user,
    bypass_login_rate_limit,
):

    test_user.hashed_password = None

    mock_user_query(mock_db, test_user)

    response = client.post(
        "/auth/login",
        json={
            "email": "customer@example.com",
            "password": "Password123!",
        },
    )

    assert response.status_code == 401


# -----------------------------------------------------
# Test 8: Duplicate registration
# -----------------------------------------------------

def test_duplicate_registration_returns_409(
    client,
    mock_db,
    test_user,
):

    mock_user_query(
        mock_db, 
        test_user
    )

    response = client.post(
        "/auth/register",
        json={
            "name": "Another Customer",
            "email": "customer@example.com",
            "phone_number": "+442083661177",
            "password": "SecurePassword123!",
            "confirm_password": "SecurePassword123!",
        },
    )

    assert response.status_code == 409

    assert response.json()["detail"] == (
        "Email already registered"
    )


# -----------------------------------------------------
# Test 9: Valid authenticated request
# -----------------------------------------------------

def test_me_with_valid_token_returns_200(
    client,
    mock_db,
    test_user,
):

    mock_user_query(mock_db, test_user)

    token = create_access_token(
        user_id=test_user.id
    )

    response = client.get(
        "/auth/me",
        headers=bearer_header(token),
    )

    assert response.status_code == 200

    data = response.json()

    assert data["id"] == test_user.id
    assert data["email"] == test_user.email

    # Sensitive information must never be exposed.
    assert "hashed_password" not in data