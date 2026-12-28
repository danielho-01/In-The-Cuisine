import pytest
from fastapi.testclient import TestClient
from uuid import uuid4
from unittest.mock import patch

from app.main import app
from app.models.user import User
from app.core.security import hash_password

LOGIN_URL = "/auth/login"
LOGOUT_URL = "/auth/logout"
REFRESH_URL = "/auth/refresh"
PROTECTED_URL = "/auth/me"

REFRESH_COOKIE = "refresh_token"


@pytest.fixture(autouse=True)
def disable_login_rate_limiting():
    """
    Disable login rate limiting for logout tests.
    Redis-backed authentication sessions and security remain fully enabled.
    """
    with patch("app.routers.auth.check_rate_limit"):
        yield


@pytest.fixture
def credentials(test_customer):
    return {
        "email": test_customer["email"],
        "password": test_customer["password"],
    }


@pytest.fixture
def test_customer(integration_db):
    password = "SecurePassword123!"

    customer = User(
        name="Logout Test Customer",
        email=f"logout-{uuid4().hex}@example.com",
        phone_number="+442083661177",
        hashed_password=hash_password(password),
        role=1,
    )

    integration_db.add(customer)
    integration_db.flush()
    integration_db.refresh(customer)

    return {
        "user": customer,
        "email": customer.email,
        "password": password,
    }


def test_login_with_database_customer(integration_client, test_customer):
    response = integration_client.post(
        LOGIN_URL,
        json={
            "email": test_customer["email"],
            "password": test_customer["password"],
        },
    )

    assert response.status_code == 200, response.text


def test_login_returns_200(integration_client, credentials):
    response = integration_client.post(
        LOGIN_URL,
        json=credentials,
    )

    assert response.status_code == 200
    assert "access_token" in response.json()


def test_logout_returns_200(integration_client, credentials):
    login_response = integration_client.post(
        LOGIN_URL,
        json=credentials,
    )

    assert login_response.status_code == 200

    response = integration_client.post(LOGOUT_URL)

    assert response.status_code == 200


def test_refresh_after_logout_returns_401(
    integration_client,
    credentials,
):
    login_response = integration_client.post(
        LOGIN_URL,
        json=credentials,
    )

    assert login_response.status_code == 200

    original_refresh_token = integration_client.cookies.get(REFRESH_COOKIE)

    assert original_refresh_token is not None

    logout_response = integration_client.post(LOGOUT_URL)

    assert logout_response.status_code == 200

    # Replay the original refresh token.
    integration_client.cookies.set(
        REFRESH_COOKIE,
        original_refresh_token,
    )

    response = integration_client.post(REFRESH_URL)

    assert response.status_code == 401


def test_protected_endpoint_without_credentials_returns_401(
    integration_client,
):
    response = integration_client.get(PROTECTED_URL)
    assert response.status_code == 401


def test_refresh_cookie_removed_after_logout(
    integration_client,
    credentials,
):
    login_response = integration_client.post(
        LOGIN_URL,
        json=credentials,
    )

    assert login_response.status_code == 200
    assert integration_client.cookies.get(REFRESH_COOKIE) is not None

    logout_response = integration_client.post(LOGOUT_URL)

    assert logout_response.status_code == 200

    assert integration_client.cookies.get(REFRESH_COOKIE) is None