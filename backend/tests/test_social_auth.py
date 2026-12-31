# backend/tests/test_social_auth.py
"""
HTTP tests for unified social authentication endpoints.

Validates the behaviour of the social authentication router
without requiring live Google, Microsoft, PostgreSQL, or Redis
services.

Test coverage:
- Google and Microsoft OAuth login initiation.
- Unsupported provider rejection.
- State-specific browser-binding cookies.
- Provider authentication errors.
- Missing browser-binding cookie rejection.
- Expired or consumed OAuth transaction handling.
- Unverified social identity rejection.
- Database transaction rollback on authentication and linking failures.
- Explicit social account link initiation and callback handling.
"""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import (
    MagicMock,
    patch,
)

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.routers import social_auth as social_auth_router
from app.services.social_auth.linking import (
    SocialAccountConflictError,
    SocialAccountCreationError,
    SocialAccountLinkError,
)
from app.services.social_auth.oauth_flow import (
    OAuthFlowError,
)

# ============================================================
# Test Configuration
# ============================================================

VALID_STATE = "valid_format_state_string_32_chars_minimum"

BROWSER_COOKIE_NAME = (
    f"oauth_browser_{VALID_STATE}"
)

GOOGLE_AUTH_URL = (
    "https://accounts.google.com/o/oauth2/v2/auth"
    "?client_id=test"
)


def _build_link_test_app(mock_db, current_user, reauth_at):
    """Build a fresh FastAPI app with auth request.state injected before TestClient start."""
    test_app = FastAPI()
    test_app.include_router(social_auth_router.router)

    @test_app.middleware("http")
    async def attach_auth_state(request, call_next):
        request.state.user_id = current_user.id
        request.state.reauthenticated_at = reauth_at
        return await call_next(request)

    test_app.dependency_overrides[get_db] = lambda: mock_db
    test_app.dependency_overrides[social_auth_router.get_current_user] = (
        lambda: current_user
    )
    return test_app


# ============================================================
# Fixtures
# ============================================================

@pytest.fixture
def mock_db():
    """
    Provide a synchronous SQLAlchemy-compatible database mock.
    """

    db = MagicMock()

    db.flush = MagicMock()
    db.commit = MagicMock()
    db.rollback = MagicMock()
    db.execute = MagicMock()
    db.get = MagicMock()

    return db


@pytest.fixture
def client(mock_db):
    """
    Provide an isolated FastAPI TestClient.
    """

    def override_get_db():
        yield mock_db

    previous_override = (
        app.dependency_overrides.get(get_db)
    )

    app.dependency_overrides[get_db] = (
        override_get_db
    )

    try:

        with TestClient(
            app,
            follow_redirects=False,
        ) as test_client:

            yield test_client

    finally:

        if previous_override is None:

            app.dependency_overrides.pop(
                get_db,
                None,
            )

        else:

            app.dependency_overrides[get_db] = (
                previous_override
            )


# ============================================================
# 1. Login Initiation
# ============================================================

@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.get_authorization_endpoint_data"
)
def test_initiate_social_login_success(
    mock_get_data,
    client: TestClient,
):
    """
    Verify successful Google OAuth authorization initiation.
    """

    mock_get_data.return_value = {
        "auth_url": GOOGLE_AUTH_URL,
        "state": VALID_STATE,
        "browser_secret": "test_secret",
    }

    response = client.get(
        "/auth/social/login/google"
    )

    assert response.status_code == 302

    assert (
        "accounts.google.com"
        in response.headers["location"]
    )

    cookie_names = [
        name
        for name in response.cookies.keys()
        if name.startswith("oauth_browser_")
    ]

    assert len(cookie_names) == 1

    assert (
        BROWSER_COOKIE_NAME
        in response.cookies
    )

    mock_get_data.assert_awaited_once_with(
        provider_name="google",
        redirect_uri="http://localhost:8000/auth/social/callback/google",
        mode="login",
    )


def test_initiate_social_login_unsupported_provider(
    client: TestClient,
):
    """
    Verify that unsupported social authentication providers are rejected.
    """

    response = client.get(
        "/auth/social/login/facebook"
    )

    assert response.status_code == 400

    assert response.json()["detail"] == (
        "Unsupported social authentication provider."
    )


# ============================================================
# 2. Browser-Binding Cookie Validation
# ============================================================

def test_callback_missing_browser_cookie(
    client: TestClient,
):
    """
    Verify that callbacks without browser-binding cookies are rejected.
    """

    response = client.get(
        "/auth/social/callback/google",
        params={
            "code": "fake_code",
            "state": VALID_STATE,
        },
    )

    assert response.status_code == 303

    assert (
        "error=expired_session"
        in response.headers["location"]
    )


# ============================================================
# 3. Provider Authentication Errors
# ============================================================

def test_callback_provider_error(
    client: TestClient,
):
    """
    Verify safe handling of provider-returned OAuth errors.
    """

    response = client.get(
        "/auth/social/callback/google",
        params={
            "error": "access_denied",
            "state": VALID_STATE,
        },
    )

    assert response.status_code == 303

    assert (
        "error=access_denied"
        in response.headers["location"]
    )


# ============================================================
# 4. Expired or Consumed OAuth Transactions
# ============================================================

@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.handle_provider_callback"
)
def test_callback_replayed_transaction(
    mock_handle_callback,
    client: TestClient,
):
    """
    Verify that expired or consumed OAuth transactions are rejected.
    """

    mock_handle_callback.side_effect = (
        OAuthFlowError(
            "Expired or consumed OAuth transaction"
        )
    )

    client.cookies.set(
        BROWSER_COOKIE_NAME,
        "secret",
    )

    response = client.get(
        "/auth/social/callback/google",
        params={
            "code": "fake_code",
            "state": VALID_STATE,
        },
    )

    assert response.status_code == 303

    assert (
        "error=authentication_failed"
        in response.headers["location"]
    )

    mock_handle_callback.assert_awaited_once()


# ============================================================
# 5. Unverified Social Identity Rejection
# ============================================================

@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.handle_provider_callback"
)
def test_callback_unverified_email_rejection(
    mock_handle_callback,
    client: TestClient,
    mock_db,
):
    """
    Verify that unverified social identities cannot create accounts.
    """

    class UnverifiedUser:
        issuer = "https://accounts.google.com"
        email = "test@example.com"
        email_verified = False
        provider_id = "google"
        provider_user_id = "12345"
        subject = "12345"

    mock_handle_callback.return_value = (
        UnverifiedUser(),
        "nonce",
        {
            "mode": "login",
            "link_user_id": None,
            "reauthenticated_at": None,
        },
    )

    client.cookies.set(
        BROWSER_COOKIE_NAME,
        "secret",
    )

    with patch(
        "app.routers.social_auth.authenticate_social_identity"
    ) as mock_link:

        mock_link.side_effect = (
            SocialAccountCreationError(
                "Verified email is required for registration"
            )
        )

        response = client.get(
            "/auth/social/callback/google",
            params={
                "code": "fake_code",
                "state": VALID_STATE,
            },
        )

        assert response.status_code == 303

        assert (
            "error=account_validation_failed"
            in response.headers["location"]
        )

        mock_link.assert_called_once()

    mock_db.rollback.assert_called_once()

    mock_db.commit.assert_not_called()


# ============================================================
# 6. Explicit Social Account Linking
# ============================================================

def test_initiate_social_link_requires_authentication(
    client: TestClient,
):
    """
    Verify that unauthenticated link requests are rejected with 401.
    """

    response = client.get(
        "/auth/social/link/google"
    )

    assert response.status_code == 401


@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.get_authorization_endpoint_data"
)
def test_initiate_social_link_success_with_recent_reauth(
    mock_get_data,
    mock_db,
):
    """
    Verify authenticated users with recent reauthentication can initiate linking.
    """

    fake_user = SimpleNamespace(
        id=42,
        email="customer@example.com",
        deleted_at=None,
    )
    recent_reauth = datetime.now(timezone.utc) - timedelta(minutes=1)
    link_app = _build_link_test_app(mock_db, fake_user, recent_reauth)

    mock_get_data.return_value = {
        "auth_url": GOOGLE_AUTH_URL,
        "state": VALID_STATE,
        "browser_secret": "link_secret",
    }

    with TestClient(link_app, follow_redirects=False) as isolated_client:
        response = isolated_client.get(
            "/auth/social/link/google"
        )

    assert response.status_code == 302
    assert "accounts.google.com" in response.headers["location"]
    assert BROWSER_COOKIE_NAME in response.cookies

    mock_get_data.assert_awaited_once()
    call_kwargs = mock_get_data.await_args.kwargs
    assert call_kwargs["provider_name"] == "google"
    assert call_kwargs["mode"] == "link"
    assert call_kwargs["link_user_id"] == 42
    assert call_kwargs["reauthenticated_at"] == recent_reauth


@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.get_authorization_endpoint_data"
)
def test_initiate_social_link_stale_reauth_returns_403(
    mock_get_data,
    mock_db,
):
    """
    Verify authenticated users with stale reauthentication (> 5 minutes) are rejected with 403.
    """

    fake_user = SimpleNamespace(
        id=42,
        email="customer@example.com",
        deleted_at=None,
    )
    stale_reauth = datetime.now(timezone.utc) - timedelta(minutes=6)
    link_app = _build_link_test_app(mock_db, fake_user, stale_reauth)

    with TestClient(link_app, follow_redirects=False) as isolated_client:
        response = isolated_client.get(
            "/auth/social/link/google"
        )

    assert response.status_code == 403
    mock_get_data.assert_not_awaited()


@pytest.mark.parametrize("provider", ["google", "microsoft"])
@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.handle_provider_callback"
)
def test_callback_link_mode_success_commits_and_redirects(
    mock_handle_callback,
    provider,
    client: TestClient,
    mock_db,
):
    """
    Verify mode='link' links the identity to the bound user and redirects to dashboard.
    """

    reauth_time = datetime.now(timezone.utc) - timedelta(minutes=2)
    existing_user = SimpleNamespace(id=42, email="customer@example.com")
    mock_db.get.return_value = existing_user

    verified_claims = SimpleNamespace(
        issuer=f"https://{provider}.example",
        email="customer@example.com",
        email_verified=True,
        provider_id=provider,
        provider_user_id=f"{provider}-sub-42",
        subject=f"{provider}-sub-42",
    )

    mock_handle_callback.return_value = (
        verified_claims,
        "nonce",
        {
            "mode": "link",
            "link_user_id": 42,
            "reauthenticated_at": reauth_time,
        },
    )

    client.cookies.set(
        BROWSER_COOKIE_NAME,
        "secret",
    )

    with patch(
        "app.routers.social_auth.link_social_identity"
    ) as mock_link_identity:
        response = client.get(
            f"/auth/social/callback/{provider}",
            params={
                "code": "valid_code",
                "state": VALID_STATE,
            },
        )

    assert response.status_code == 303
    assert response.headers["location"].endswith(
        f"/dashboard?linked={provider}"
    )
    mock_link_identity.assert_called_once()
    mock_db.flush.assert_called_once()
    mock_db.commit.assert_called_once()
    mock_db.rollback.assert_not_called()


@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.handle_provider_callback"
)
def test_callback_link_mode_conflict_rolls_back(
    mock_handle_callback,
    client: TestClient,
    mock_db,
):
    """
    Verify mode='link' rolls back on conflict without committing.
    """

    reauth_time = datetime.now(timezone.utc) - timedelta(minutes=2)
    existing_user = SimpleNamespace(id=42, email="customer@example.com")
    mock_db.get.return_value = existing_user

    verified_claims = SimpleNamespace(
        issuer="https://accounts.google.com",
        email="customer@example.com",
        email_verified=True,
        provider_id="google",
        provider_user_id="google-sub-other",
        subject="google-sub-other",
    )

    mock_handle_callback.return_value = (
        verified_claims,
        "nonce",
        {
            "mode": "link",
            "link_user_id": 42,
            "reauthenticated_at": reauth_time,
        },
    )

    client.cookies.set(
        BROWSER_COOKIE_NAME,
        "secret",
    )

    with patch(
        "app.routers.social_auth.link_social_identity",
        side_effect=SocialAccountConflictError("Already linked"),
    ):
        response = client.get(
            "/auth/social/callback/google",
            params={
                "code": "valid_code",
                "state": VALID_STATE,
            },
        )

    assert response.status_code == 303
    assert "error=account_conflict" in response.headers["location"]
    mock_db.rollback.assert_called_once()
    mock_db.commit.assert_not_called()


@patch(
    "app.services.social_auth.oauth_flow."
    "OAuthFlowService.handle_provider_callback"
)
def test_callback_link_mode_stale_reauth_redirects_with_reauth_required(
    mock_handle_callback,
    client: TestClient,
    mock_db,
):
    """
    Verify mode='link' redirects with reauth_required when link_social_identity rejects reauth.
    """

    stale_reauth = datetime.now(timezone.utc) - timedelta(minutes=15)
    existing_user = SimpleNamespace(id=42, email="customer@example.com")
    mock_db.get.return_value = existing_user

    verified_claims = SimpleNamespace(
        issuer="https://accounts.google.com",
        email="customer@example.com",
        email_verified=True,
        provider_id="google",
        provider_user_id="google-sub-42",
        subject="google-sub-42",
    )

    mock_handle_callback.return_value = (
        verified_claims,
        "nonce",
        {
            "mode": "link",
            "link_user_id": 42,
            "reauthenticated_at": stale_reauth,
        },
    )

    client.cookies.set(
        BROWSER_COOKIE_NAME,
        "secret",
    )

    with patch(
        "app.routers.social_auth.link_social_identity",
        side_effect=SocialAccountLinkError("Stale reauthentication"),
    ):
        response = client.get(
            "/auth/social/callback/google",
            params={
                "code": "valid_code",
                "state": VALID_STATE,
            },
        )

    assert response.status_code == 303
    assert "error=reauth_required" in response.headers["location"]
    mock_db.rollback.assert_called_once()
    mock_db.commit.assert_not_called()


# ============================================================
# End of Tests
# ============================================================