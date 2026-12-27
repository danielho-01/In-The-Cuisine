from urllib.parse import parse_qs, urlparse
from unittest.mock import AsyncMock, Mock

import pytest

from app.services.social_auth import providers
from app.services.social_auth.base import (
    generate_login_values,
    pkce_s256_challenge,
)


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

TEST_TENANT_ID = "12345678-1234-5678-9abc-123456789abc"

TEST_REDIRECT_URI = "https://app.example.test/callback"

GOOGLE_AUTHORIZATION_ENDPOINT = (
    "https://accounts.google.com/o/oauth2/v2/auth"
)

MICROSOFT_AUTHORIZATION_ENDPOINT = (
    "https://login.microsoftonline.com/"
    f"{TEST_TENANT_ID}/oauth2/v2.0/authorize"
)

MICROSOFT_DISCOVERY_URL = (
    "https://login.microsoftonline.com/"
    f"{TEST_TENANT_ID}/v2.0/.well-known/openid-configuration"
)


# ---------------------------------------------------------
# Fixtures
# ---------------------------------------------------------

@pytest.fixture
def oidc_env(monkeypatch):
    """Configure Google and Microsoft test credentials."""

    monkeypatch.setenv(
        "GOOGLE_CLIENT_ID",
        "google-client",
    )
    monkeypatch.setenv(
        "GOOGLE_CLIENT_SECRET",
        "google-secret",
    )
    monkeypatch.setenv(
        "GOOGLE_REDIRECT_URI",
        TEST_REDIRECT_URI,
    )

    monkeypatch.setenv(
        "MICROSOFT_CLIENT_ID",
        "microsoft-client",
    )
    monkeypatch.setenv(
        "MICROSOFT_CLIENT_SECRET",
        "microsoft-secret",
    )
    monkeypatch.setenv(
        "MICROSOFT_REDIRECT_URI",
        TEST_REDIRECT_URI,
    )
    monkeypatch.setenv(
        "MICROSOFT_TENANT_ID",
        TEST_TENANT_ID,
    )


# ---------------------------------------------------------
# Google Authorization URL
# ---------------------------------------------------------

@pytest.mark.asyncio
async def test_google_authorization_url_includes_oauth_and_pkce_parameters(
    oidc_env,
):
    provider = providers.GoogleOIDCProvider()

    provider.discovery.get_metadata = AsyncMock(
        return_value={
            "authorization_endpoint": GOOGLE_AUTHORIZATION_ENDPOINT,
        }
    )

    state, nonce, code_verifier = generate_login_values()

    authorization_url = await provider.get_authorization_url(
        state=state,
        nonce=nonce,
        code_verifier=code_verifier,
    )

    parsed = urlparse(authorization_url)
    params = parse_qs(parsed.query)

    assert parsed.scheme == "https"
    assert parsed.netloc == "accounts.google.com"
    assert parsed.path == "/o/oauth2/v2/auth"

    assert params["client_id"] == ["google-client"]
    assert params["redirect_uri"] == [TEST_REDIRECT_URI]
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid email profile"]

    assert params["state"] == [state]
    assert params["nonce"] == [nonce]

    assert params["code_challenge_method"] == ["S256"]
    assert params["code_challenge"] == [
        pkce_s256_challenge(code_verifier)
    ]

    provider.discovery.get_metadata.assert_awaited_once_with()


# ---------------------------------------------------------
# Microsoft Authorization URL
# ---------------------------------------------------------

@pytest.mark.asyncio
async def test_microsoft_authorization_url_includes_oauth_and_pkce_parameters(
    oidc_env,
):
    provider = providers.MicrosoftEntraOIDCProvider()

    provider.discovery.get_metadata = AsyncMock(
        return_value={
            "authorization_endpoint": MICROSOFT_AUTHORIZATION_ENDPOINT,
        }
    )

    state, nonce, code_verifier = generate_login_values()

    authorization_url = await provider.get_authorization_url(
        state=state,
        nonce=nonce,
        code_verifier=code_verifier,
    )

    parsed = urlparse(authorization_url)
    params = parse_qs(parsed.query)

    assert parsed.scheme == "https"
    assert parsed.netloc == "login.microsoftonline.com"

    assert parsed.path == (
        f"/{TEST_TENANT_ID}/oauth2/v2.0/authorize"
    )

    assert params["client_id"] == ["microsoft-client"]
    assert params["redirect_uri"] == [TEST_REDIRECT_URI]
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid email profile"]

    assert params["state"] == [state]
    assert params["nonce"] == [nonce]

    assert params["response_mode"] == ["query"]

    assert params["code_challenge_method"] == ["S256"]
    assert params["code_challenge"] == [
        pkce_s256_challenge(code_verifier)
    ]

    provider.discovery.get_metadata.assert_awaited_once_with()


# ---------------------------------------------------------
# Microsoft Discovery Configuration
# ---------------------------------------------------------

def test_microsoft_discovery_url_uses_configured_tenant(
    oidc_env,
):
    provider = providers.MicrosoftEntraOIDCProvider()

    assert (
        provider.discovery.discovery_url
        == MICROSOFT_DISCOVERY_URL
    )

    assert provider.tenant == TEST_TENANT_ID


# ---------------------------------------------------------
# Authorization Code Exchange
# ---------------------------------------------------------

@pytest.mark.parametrize(
    (
        "provider_class",
        "client_id",
        "client_secret",
    ),
    [
        (
            providers.GoogleOIDCProvider,
            "google-client",
            "google-secret",
        ),
        (
            providers.MicrosoftEntraOIDCProvider,
            "microsoft-client",
            "microsoft-secret",
        ),
    ],
)
@pytest.mark.asyncio
async def test_exchange_code_posts_expected_form_and_validates_response(
    monkeypatch,
    oidc_env,
    provider_class,
    client_id,
    client_secret,
):
    provider = provider_class()

    token_endpoint = (
        "https://issuer.example.test/token"
    )

    token_payload = {
        "access_token": "test-access-token",
        "token_type": "Bearer",
        "id_token": "test-id-token",
    }

    expected_result = object()

    provider.discovery.get_metadata = AsyncMock(
        return_value={
            "token_endpoint": token_endpoint,
        }
    )

    validate_response = Mock(
        return_value=expected_result
    )

    monkeypatch.setattr(
        providers,
        "validate_token_response",
        validate_response,
    )

    response = Mock()
    response.json.return_value = token_payload
    response.raise_for_status = Mock()

    client = Mock()
    client.post = AsyncMock(
        return_value=response
    )

    class AsyncClientContext:
        async def __aenter__(self):
            return client

        async def __aexit__(
            self,
            exc_type,
            exc,
            traceback,
        ):
            return False

    async_client = Mock(
        return_value=AsyncClientContext()
    )

    monkeypatch.setattr(
        providers.httpx,
        "AsyncClient",
        async_client,
    )

    _, _, code_verifier = generate_login_values()

    result = await provider.exchange_code_for_tokens(
        code="authorization-code",
        code_verifier=code_verifier,
    )

    assert result is expected_result

    provider.discovery.get_metadata.assert_awaited_once_with()

    async_client.assert_called_once_with(
        timeout=10.0
    )

    client.post.assert_awaited_once_with(
        token_endpoint,
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": "authorization-code",
            "code_verifier": code_verifier,
            "grant_type": "authorization_code",
            "redirect_uri": TEST_REDIRECT_URI,
        },
    )

    response.raise_for_status.assert_called_once_with()

    validate_response.assert_called_once_with(
        token_payload
    )