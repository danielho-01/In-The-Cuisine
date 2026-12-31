# backend/tests/test_social_auth.py

"""
HTTP tests for unified social authentication endpoints.

ITC-112: Unified Social Authentication Framework

Validates the behaviour of the social authentication router
without requiring live Google, Microsoft, PostgreSQL, or Redis
services.

Test coverage:
    - Google OAuth login initiation.
    - Unsupported provider rejection.
    - State-specific browser-binding cookies.
    - Provider authentication errors.
    - Missing browser-binding cookie rejection.
    - Expired or consumed OAuth transaction handling.
    - Unverified social identity rejection.
    - Database transaction rollback on authentication failures.

Testing strategy:
    - FastAPI TestClient executes HTTP requests.
    - OAuth service methods are mocked asynchronously.
    - SQLAlchemy database operations are mocked synchronously.
    - Social identity resolution is mocked synchronously.
    - FastAPI dependency overrides isolate the database.

Security requirements:
    - Unsupported providers must be rejected.
    - OAuth browser-binding cookies must be state-specific.
    - Missing browser-binding cookies must prevent authentication.
    - Provider errors must not establish application sessions.
    - Expired OAuth transactions must not be replayed.
    - Unverified emails must not create customer accounts.
    - Failed social account creation must roll back transactions.
"""

from unittest.mock import (
    MagicMock,
    patch,
)

import pytest
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.services.social_auth.linking import (
    SocialAccountCreationError,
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


# ============================================================
# Fixtures
# ============================================================

@pytest.fixture
def mock_db():
    """
    Provide a synchronous SQLAlchemy-compatible database mock.

    Returns:
        MagicMock: Mock database session implementing synchronous
        SQLAlchemy operations.

    Expected behaviour:
        - Database operations return synchronously.
        - Flush, commit, and rollback calls can be asserted.
        - No real PostgreSQL connection is established.

    Notes:
        The production application uses sqlalchemy.orm.Session.
        Database operations must therefore use MagicMock rather
        than AsyncMock.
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

    Args:
        mock_db: Synchronous database session mock.

    Yields:
        TestClient: HTTP client configured with the mocked
        database dependency.

    Expected behaviour:
        - Requests execute against the actual FastAPI router.
        - Database access uses the supplied mock.
        - Dependency overrides are restored after each test.

    Security:
        Prevents authentication tests from accessing the
        development or production PostgreSQL database.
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

    Expected behaviour:
        - The login endpoint returns HTTP 302.
        - The browser is redirected to Google's authorization URL.
        - A state-specific browser-binding cookie is created.
        - Exactly one OAuth browser-binding cookie is issued.
        - The OAuth authorization service is invoked once.

    Security:
        State-specific browser cookies help protect against
        login CSRF and OAuth session-swapping attacks.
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

    mock_get_data.assert_awaited_once()


def test_initiate_social_login_unsupported_provider(
    client: TestClient,
):
    """
    Verify that unsupported social authentication providers are rejected.

    Expected behaviour:
        - The endpoint returns HTTP 400.
        - The response identifies an unsupported provider.
        - No OAuth authorization flow is initiated.

    Security:
        Prevents arbitrary or unconfigured identity providers
        from participating in authentication.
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

    Expected behaviour:
        - The callback receives a valid-looking OAuth state.
        - No matching browser-binding cookie is present.
        - The router returns HTTP 303.
        - The browser is redirected with an expired-session error.

    Security:
        Prevents callbacks initiated outside the original
        browser authentication transaction from succeeding.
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

    Expected behaviour:
        - The provider returns an access_denied error.
        - The router returns HTTP 303.
        - The browser is redirected to the frontend login page.
        - The error is represented using a safe error identifier.

    Security:
        The router must not consume or delete another
        user's OAuth transaction based solely on
        untrusted callback parameters.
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

    Expected behaviour:
        - A callback contains an authorization code and state.
        - The browser-binding cookie is present.
        - The OAuth service reports an invalid transaction.
        - The router redirects with authentication_failed.
        - No successful authentication response is returned.

    Security:
        Prevents reuse of expired or previously consumed
        OAuth authorization transactions.

    Notes:
        Redis atomic-consumption behaviour is tested
        separately in test_oauth_flow.py.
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

    Expected behaviour:
        - The OAuth callback returns a social identity.
        - The identity has an unverified email address.
        - Social account creation raises SocialAccountCreationError.
        - The database transaction is rolled back.
        - No database commit occurs.
        - The router redirects with account_validation_failed.

    Security:
        Prevents unverified provider email addresses
        from being trusted during customer registration.

    Notes:
        This test verifies router error handling.

        Actual email-verification enforcement is tested
        separately in test_social_linking.py.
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
# End of Tests
# ============================================================