# backend/tests/test_social_auth.py

"""
HTTP tests for the unified social authentication router (ITC-112).

Dependencies are replaced so no live OIDC, PostgreSQL,
or Redis connection is required.

The tests validate:
- OAuth login initiation
- Browser-binding cookies
- Provider validation
- OAuth callback validation
- Social identity resolution
- Database transaction handling
- Session creation
- Authentication failure cleanup
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import IntegrityError

from app.database import get_db
from app.routers import social_auth as module
from app.services.auth_session import SessionCreationError
from app.services.social_auth.linking import (
    SocialAccountConflictError,
)
from app.services.social_auth.oauth_flow import OAuthFlowError

STATE = "A" * 43
SECRET = "browser-secret"
COOKIE_NAME = f"oauth_browser_{STATE}"

FRONTEND_URL = "http://localhost:5173"
CALLBACK_URL = "http://localhost:8000/auth/social/callback"
PROVIDER_AUTH_URL = "https://provider.example/authorize"


# ============================================================
# Test Environment
# ============================================================

@pytest.fixture
def environment(monkeypatch):
    """
    Construct an isolated FastAPI application.

    Database operations are synchronous.

    OAuth operations remain asynchronous.

    No real PostgreSQL, Redis, or OIDC provider is used.
    """

    app = FastAPI()

    app.include_router(module.router)

    # --------------------------------------------------------
    # Mock synchronous database session
    # --------------------------------------------------------

    db = SimpleNamespace(
        flush=Mock(),
        commit=Mock(),
        rollback=Mock(),
    )

    # --------------------------------------------------------
    # Mock asynchronous OAuth service
    # --------------------------------------------------------

    flow = SimpleNamespace(
        get_authorization_endpoint_data=AsyncMock(
            return_value={
                "auth_url": PROVIDER_AUTH_URL,
                "state": STATE,
                "browser_secret": SECRET,
            }
        ),
        handle_provider_callback=AsyncMock(
            return_value=(
                Mock(name="social_user"),
                "nonce",
            )
        ),
    )

    # --------------------------------------------------------
    # Mock application session service
    # --------------------------------------------------------

    session = SimpleNamespace(
        refresh_token="refresh-secret",
    )

    session_service = SimpleNamespace(
        issue_user_session=Mock(
            return_value=session
        ),
        attach_session_cookies=Mock(),
        revoke_refresh_token=Mock(
            return_value=True
        ),
    )

    # --------------------------------------------------------
    # Mock synchronous social identity resolution
    # --------------------------------------------------------

    link = Mock(
        return_value=SimpleNamespace(id=17)
    )

    # --------------------------------------------------------
    # Override FastAPI dependencies
    # --------------------------------------------------------

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db

    app.dependency_overrides[
        module.get_oauth_flow_service
    ] = lambda: flow

    monkeypatch.setattr(
        module,
        "authenticate_social_identity",
        link,
    )

    monkeypatch.setattr(
        module,
        "auth_session_service",
        session_service,
    )

    monkeypatch.setattr(
        module,
        "FRONTEND_URL",
        FRONTEND_URL,
    )

    monkeypatch.setattr(
        module,
        "OAUTH_CALLBACK_BASE_URL",
        CALLBACK_URL,
    )

    return (
        app,
        db,
        flow,
        session_service,
        link,
    )


# ============================================================
# HTTP Request Helper
# ============================================================

async def request(
    app,
    path,
    *,
    cookies=None,
):
    """Send an isolated HTTP request to the test application."""

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://localhost:8000",
        follow_redirects=False,
        cookies=cookies,
    ) as client:

        return await client.get(path)


# ============================================================
# Login Initiation Tests
# ============================================================

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "provider",
    ["google", "microsoft"],
)
async def test_login_sets_browser_cookie_and_redirects(
    environment,
    provider,
):
    """Login initiation redirects and creates a binding cookie."""

    app, _, flow, _, _ = environment

    response = await request(
        app,
        f"/auth/social/login/{provider}",
    )

    assert response.status_code == 302

    assert (
        response.headers["location"]
        == PROVIDER_AUTH_URL
    )

    assert COOKIE_NAME in response.cookies

    cookie_header = response.headers[
        "set-cookie"
    ].lower()

    assert "httponly" in cookie_header
    assert "samesite=lax" in cookie_header
    assert "path=/auth/social" in cookie_header

    flow.get_authorization_endpoint_data.assert_awaited_once()

    assert (
        flow.get_authorization_endpoint_data
        .await_args.kwargs["provider_name"]
        == provider
    )


@pytest.mark.asyncio
async def test_unsupported_provider(environment):
    """Unsupported providers are rejected."""

    app, _, flow, _, _ = environment

    response = await request(
        app,
        "/auth/social/login/unknown",
    )

    assert response.status_code == 400

    flow.get_authorization_endpoint_data.assert_not_awaited()


@pytest.mark.asyncio
async def test_initiation_failure_returns_503(environment):
    """OAuth initialization failures return HTTP 503."""

    app, _, flow, _, _ = environment

    flow.get_authorization_endpoint_data.side_effect = (
        RuntimeError("provider unavailable")
    )

    response = await request(
        app,
        "/auth/social/login/google",
    )

    assert response.status_code == 503


# ============================================================
# Invalid Callback Tests
# ============================================================

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "suffix",
    [
        "?state=" + STATE,
        "?code=abc",
        "?code=abc&state=invalid",
        "?code=abc&state=" + STATE,
        "?error=access_denied&state=" + STATE,
    ],
)
async def test_invalid_callbacks_never_link_or_issue_session(
    environment,
    suffix,
):
    """Invalid callbacks cannot create authentication sessions."""

    app, db, flow, session_service, link = environment

    response = await request(
        app,
        "/auth/social/callback/google" + suffix,
    )

    assert response.status_code == 303

    assert response.headers["location"].startswith(
        f"{FRONTEND_URL}/login?error="
    )

    flow.handle_provider_callback.assert_not_awaited()

    link.assert_not_called()

    session_service.issue_user_session.assert_not_called()

    db.commit.assert_not_called()


# ============================================================
# Successful Callback Tests
# ============================================================

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "provider",
    ["google", "microsoft"],
)
async def test_successful_callback_creates_session(
    environment,
    provider,
):
    """Successful OAuth callback resolves the user and issues a session."""

    app, db, flow, session_service, link = environment

    response = await request(
        app,
        (
            f"/auth/social/callback/{provider}"
            f"?code=abc&state={STATE}"
        ),
        cookies={
            COOKIE_NAME: SECRET,
        },
    )

    assert response.status_code == 303

    assert (
        response.headers["location"]
        == f"{FRONTEND_URL}/dashboard"
    )

    flow.handle_provider_callback.assert_awaited_once()

    callback_kwargs = (
        flow.handle_provider_callback
        .await_args.kwargs
    )

    assert callback_kwargs["provider_name"] == provider

    assert callback_kwargs["browser_secret"] == SECRET

    # Verify the synchronous linking service was called.
    link.assert_called_once()

    link_kwargs = link.call_args.kwargs

    assert link_kwargs["provider"] == provider

    # Ensure only normalized claims are passed.
    assert (
        link_kwargs["claims"]
        is flow.handle_provider_callback.return_value[0]
    )

    db.flush.assert_called_once()

    db.commit.assert_called_once()

    session_service.issue_user_session.assert_called_once_with(
        user_id=17
    )

    session_service.attach_session_cookies.assert_called_once()

    assert COOKIE_NAME in response.headers.get(
        "set-cookie",
        "",
    )


# ============================================================
# OAuth Failure Tests
# ============================================================

@pytest.mark.asyncio
async def test_oauth_failure_never_links(environment):
    """Failed OAuth verification cannot create a user session."""

    app, db, flow, session_service, link = environment

    flow.handle_provider_callback.side_effect = OAuthFlowError(
        "invalid state"
    )

    response = await request(
        app,
        f"/auth/social/callback/google?code=abc&state={STATE}",
        cookies={
            COOKIE_NAME: SECRET,
        },
    )

    assert response.status_code == 303

    assert "authentication_failed" in response.headers[
        "location"
    ]

    link.assert_not_called()

    db.commit.assert_not_called()

    session_service.issue_user_session.assert_not_called()


# ============================================================
# Database Transaction Tests
# ============================================================

@pytest.mark.asyncio
async def test_linking_conflict_rolls_back(environment):
    """Account conflicts trigger a database rollback."""

    app, db, _, session_service, link = environment

    link.side_effect = SocialAccountConflictError(
        "link conflict"
    )

    response = await request(
        app,
        f"/auth/social/callback/google?code=abc&state={STATE}",
        cookies={
            COOKIE_NAME: SECRET,
        },
    )

    assert response.status_code == 303

    assert "account_conflict" in response.headers[
        "location"
    ]

    db.rollback.assert_called_once()

    db.commit.assert_not_called()

    session_service.issue_user_session.assert_not_called()


@pytest.mark.asyncio
async def test_database_failure_rolls_back(environment):
    """Database integrity failures trigger rollback."""

    app, db, _, session_service, _ = environment

    db.flush.side_effect = IntegrityError(
        "INSERT",
        {},
        Exception("duplicate"),
    )

    response = await request(
        app,
        f"/auth/social/callback/google?code=abc&state={STATE}",
        cookies={
            COOKIE_NAME: SECRET,
        },
    )

    assert response.status_code == 303

    assert "database_conflict" in response.headers[
        "location"
    ]

    db.rollback.assert_called_once()

    session_service.issue_user_session.assert_not_called()


# ============================================================
# Session Failure Tests
# ============================================================

@pytest.mark.asyncio
async def test_session_failure_redirects_without_cookies(
    environment,
):
    """Session issuance failures must not authenticate the browser."""

    app, db, _, session_service, _ = environment

    session_service.issue_user_session.side_effect = (
        SessionCreationError("failed")
    )

    response = await request(
        app,
        f"/auth/social/callback/google?code=abc&state={STATE}",
        cookies={
            COOKIE_NAME: SECRET,
        },
    )

    assert response.status_code == 303

    assert "session_creation_failed" in response.headers[
        "location"
    ]

    db.commit.assert_called_once()

    session_service.attach_session_cookies.assert_not_called()


@pytest.mark.asyncio
async def test_cookie_attachment_failure_does_not_redirect_to_dashboard(
    environment,
):
    """Cookie attachment failures cannot result in successful login."""

    app, _, _, session_service, _ = environment

    session_service.attach_session_cookies.side_effect = (
        RuntimeError("cookie failure")
    )

    response = await request(
        app,
        f"/auth/social/callback/google?code=abc&state={STATE}",
        cookies={
            COOKIE_NAME: SECRET,
        },
    )

    assert response.status_code == 303

    assert "/login?error=" in response.headers[
        "location"
    ]

    # A created refresh session must be revoked.
    session_service.revoke_refresh_token.assert_called_once()