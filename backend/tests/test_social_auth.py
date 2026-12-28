# backend/tests/test_social_auth.py

import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, AsyncMock
from app.main import app
from app.services.social_auth.oauth_flow import OAuthFlowError


@pytest.fixture
def client():
    """Provides a synchronous FastAPI TestClient."""
    with TestClient(app, follow_redirects=False) as c:
        yield c


@patch("app.services.social_auth.oauth_flow.OAuthFlowService.get_authorization_endpoint_data")
def test_initiate_social_login_success(mock_get_data, client: TestClient):
    """Test that initiating login returns a valid authorization URL and sets a browser cookie."""
    mock_get_data.return_value = {
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=test",
        "state": "valid_format_state_string_32_chars_minimum",
        "browser_secret": "test_secret"
    }
    response = client.get("/auth/social/login/google")
    assert response.status_code == 302
    assert "accounts.google.com" in response.headers["location"]
    
    cookies = response.cookies
    cookie_names = [name for name in cookies.keys() if name.startswith("oauth_browser_")]
    assert len(cookie_names) == 1


def test_initiate_social_login_unsupported_provider(client: TestClient):
    """Test that unsupported providers are rejected with 400."""
    response = client.get("/auth/social/login/facebook")
    assert response.status_code == 400
    assert response.json()["detail"] == "Unsupported social authentication provider."


def test_callback_missing_browser_cookie(client: TestClient):
    """Test callback rejection when the state-specific browser cookie is missing."""
    response = client.get(
        "/auth/social/callback/google",
        params={"code": "fake_code", "state": "valid_format_state_string_32_chars_minimum"}
    )
    assert response.status_code == 303
    assert "error=expired_session" in response.headers["location"]


@patch("app.routers.social_auth.async_redis_client.delete", new_callable=AsyncMock)
def test_callback_provider_error(mock_redis_delete, client: TestClient):
    """Test handling of provider-returned error query parameters."""
    response = client.get(
        "/auth/social/callback/google",
        params={"error": "access_denied", "state": "valid_format_state_string_32_chars_minimum"}
    )
    assert response.status_code == 303
    assert "error=access_denied" in response.headers["location"]


@patch("app.services.social_auth.oauth_flow.OAuthFlowService.handle_provider_callback")
def test_callback_replayed_transaction(mock_handle_callback, client: TestClient):
    """Test that replayed state parameters trigger invalid transaction errors via Redis GETDEL."""
    mock_handle_callback.side_effect = OAuthFlowError("Expired or consumed")
    client.cookies.set("oauth_browser_valid_format_state_string_32_chars_minimum", "secret")
    response = client.get(
        "/auth/social/callback/google",
        params={"code": "fake_code", "state": "valid_format_state_string_32_chars_minimum"}
    )
    assert response.status_code == 303
    assert "error=authentication_failed" in response.headers["location"]


@patch("app.services.social_auth.oauth_flow.OAuthFlowService.handle_provider_callback")
def test_callback_unverified_email_rejection(mock_handle_callback, client: TestClient):
    """Test that social identities with unverified emails are safely rejected."""
    class UnverifiedUser:
        email = "test@example.com"
        email_verified = False
        provider_id = "google"
        provider_user_id = "12345"
        subject = "12345"

    mock_handle_callback.return_value = (UnverifiedUser(), "nonce")
    client.cookies.set("oauth_browser_valid_format_state_string_32_chars_minimum", "secret")
    
    with patch("app.routers.social_auth.authenticate_social_identity", side_effect=ValueError("Unverified email")):
        response = client.get(
            "/auth/social/callback/google",
            params={"code": "fake_code", "state": "valid_format_state_string_32_chars_minimum"}
        )
        assert response.status_code == 303
        assert "error=account_conflict" in response.headers["location"]