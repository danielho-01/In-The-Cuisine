# backend/tests/test_oidc_providers.py
from urllib.parse import parse_qs, urlparse
from unittest.mock import AsyncMock, Mock

import pytest

from app.services.social_auth import providers


@pytest.fixture
def oidc_env(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "google-client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "google-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "https://app.example.test/callback")

    monkeypatch.setenv("MICROSOFT_CLIENT_ID", "microsoft-client")
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "microsoft-secret")
    monkeypatch.setenv(
        "MICROSOFT_REDIRECT_URI", "https://app.example.test/callback"
    )
    monkeypatch.delenv("MICROSOFT_TENANT_ID", raising=False)


def test_google_authorization_url_includes_oauth_and_pkce_parameters(oidc_env):
    provider = providers.GoogleOIDCProvider()

    parsed = urlparse(
        provider.get_authorization_url(
            state="state-value",
            nonce="nonce-value",
            code_verifier="verifier-value",
        )
    )
    params = parse_qs(parsed.query)

    assert parsed.scheme == "https"
    assert parsed.netloc == "accounts.google.com"
    assert parsed.path == "/o/oauth2/v2/auth"
    assert params["client_id"] == ["google-client"]
    assert params["redirect_uri"] == [
        "https://app.example.test/callback"
    ]
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid email profile"]
    assert params["state"] == ["state-value"]
    assert params["nonce"] == ["nonce-value"]
    assert params["code_challenge_method"] == ["S256"]
    assert params["code_challenge"] == [
        providers.pkce_s256_challenge("verifier-value")
    ]


def test_microsoft_authorization_url_includes_oauth_and_pkce_parameters(oidc_env):
    provider = providers.MicrosoftEntraOIDCProvider()

    parsed = urlparse(
        provider.get_authorization_url(
            state="state-value",
            nonce="nonce-value",
            code_verifier="verifier-value",
        )
    )
    params = parse_qs(parsed.query)

    assert parsed.scheme == "https"
    assert parsed.netloc == "login.microsoftonline.com"
    assert parsed.path == "/common/oauth2/v2.0/authorize"
    assert params["client_id"] == ["microsoft-client"]
    assert params["redirect_uri"] == [
        "https://app.example.test/callback"
    ]
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid email profile User.Read"]
    assert params["state"] == ["state-value"]
    assert params["nonce"] == ["nonce-value"]
    assert params["response_mode"] == ["query"]
    assert params["code_challenge_method"] == ["S256"]
    assert params["code_challenge"] == [
        providers.pkce_s256_challenge("verifier-value")
    ]


def test_microsoft_discovery_url_uses_configured_tenant(monkeypatch):
    monkeypatch.setenv("MICROSOFT_TENANT_ID", "organizations")

    provider = providers.MicrosoftEntraOIDCProvider()

    assert provider.discovery.url == (
        "https://login.microsoftonline.com/organizations/"
        "v2.0/.well-known/openid-configuration"
    )


@pytest.mark.parametrize(
    ("provider_class", "client_id", "client_secret", "redirect_uri"),
    [
        (
            providers.GoogleOIDCProvider,
            "google-client",
            "google-secret",
            "https://app.example.test/callback",
        ),
        (
            providers.MicrosoftEntraOIDCProvider,
            "microsoft-client",
            "microsoft-secret",
            "https://app.example.test/callback",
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
    redirect_uri,
):
    provider = provider_class()
    token_endpoint = "https://issuer.example.test/token"
    token_payload = {"access_token": "test-access-token"}
    expected_result = object()

    provider.discovery.get_metadata = AsyncMock(
        return_value={"token_endpoint": token_endpoint}
    )
    validate_response = Mock(return_value=expected_result)
    monkeypatch.setattr(providers, "validate_token_response", validate_response)

    response = Mock()
    response.json.return_value = token_payload
    response.raise_for_status = Mock()

    client = Mock()
    client.post = AsyncMock(return_value=response)

    class AsyncClientContext:
        async def __aenter__(self):
            return client

        async def __aexit__(self, exc_type, exc, traceback):
            return False

    async_client = Mock(return_value=AsyncClientContext())
    monkeypatch.setattr(providers.httpx, "AsyncClient", async_client)

    result = await provider.exchange_code_for_tokens(
        code="authorization-code",
        code_verifier="pkce-verifier",
    )

    assert result is expected_result
    provider.discovery.get_metadata.assert_awaited_once_with()
    async_client.assert_called_once_with(timeout=10.0)
    client.post.assert_awaited_once_with(
        token_endpoint,
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": "authorization-code",
            "code_verifier": "pkce-verifier",
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
        },
    )
    response.raise_for_status.assert_called_once_with()
    validate_response.assert_called_once_with(token_payload)
