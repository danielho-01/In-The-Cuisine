# backend/app/services/social_auth/providers.py
"""
Unified OpenID Connect provider implementations.

Supports:
- Google OpenID Connect
- Microsoft Entra ID
- Authorization Code Flow with PKCE S256
- OIDC discovery
- Secure authorization-code exchange
- ID token verification
"""

import os
from typing import Any
from urllib.parse import urlencode

import httpx

from .base import (
    BaseOIDCProvider,
    SocialProviderName,
    OIDCTokenResponse,
    SocialIdentityClaims,
    TokenEndpointError,
    InvalidTokenResponseError,
    pkce_s256_challenge,
    validate_token_response,
)

from .discovery import (
    GOOGLE_DISCOVERY_URL,
    GOOGLE_ISSUER,
    OIDCDiscoveryClient,
)

from .verifier import (
    JWKSKeyCache,
    microsoft_expected_issuer,
    verify_oidc_id_token,
)


# ============================================================
# Compatibility aliases
# ============================================================

SocialUser = SocialIdentityClaims


# ============================================================
# Shared OIDC Provider
# ============================================================

class OIDCProvider(BaseOIDCProvider):
    """
    Shared implementation for OIDC authentication providers.

    Responsibilities:
    - Validate provider configuration.
    - Retrieve validated OIDC metadata.
    - Generate authorization URLs using PKCE S256.
    - Exchange authorization codes for tokens.
    - Validate token endpoint responses.
    - Verify ID tokens using the shared verifier.
    """

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        discovery_url: str,
        expected_issuer: str,
        scopes: str,
    ) -> None:

        required_values = {
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "discovery_url": discovery_url,
            "expected_issuer": expected_issuer,
            "scopes": scopes,
        }

        for name, value in required_values.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"OIDC {name} is required"
                )

        self.client_id = client_id.strip()
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri.strip()
        self.expected_issuer = expected_issuer.strip()
        self.scopes = scopes.strip()

        # Shared OIDC discovery client.
        self.discovery = OIDCDiscoveryClient(
            discovery_url
        )

        if (
            self.discovery.expected_issuer
            != self.expected_issuer
        ):
            raise ValueError(
                "OIDC discovery issuer configuration mismatch"
            )

        # Persistent JWKS cache.
        self.key_cache = JWKSKeyCache(
            discovery=self.discovery,
            ttl_seconds=3600,
        )

    # ========================================================
    # Authorization URL
    # ========================================================

    async def get_authorization_url(
        self,
        *,
        state: str,
        nonce: str,
        code_verifier: str,
    ) -> str:
        """
        Generate an OIDC authorization URL.

        The PKCE S256 challenge is derived from the verifier.
        """

        if not isinstance(state, str) or not state.strip():
            raise ValueError(
                "OIDC state is required"
            )

        if not isinstance(nonce, str) or not nonce.strip():
            raise ValueError(
                "OIDC nonce is required"
            )

        code_challenge = pkce_s256_challenge(
            code_verifier
        )

        metadata = await self.discovery.get_metadata()

        authorization_endpoint = metadata[
            "authorization_endpoint"
        ]

        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": self.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "response_mode": "query",
        }

        return (
            f"{authorization_endpoint}?"
            f"{urlencode(params)}"
        )

    # ========================================================
    # Authorization Code Exchange
    # ========================================================

    async def exchange_code_for_tokens(
        self,
        *,
        code: str,
        code_verifier: str,
    ) -> OIDCTokenResponse:
        """
        Exchange an authorization code for OIDC tokens.

        Uses the registered redirect URI and PKCE verifier.
        """

        if not isinstance(code, str) or not code.strip():
            raise TokenEndpointError(
                "Missing authorization code"
            )

        # Validate the PKCE verifier.
        pkce_s256_challenge(
            code_verifier
        )

        metadata = await self.discovery.get_metadata()

        token_endpoint = metadata[
            "token_endpoint"
        ]

        try:
            async with httpx.AsyncClient(
                timeout=10.0
            ) as client:

                response = await client.post(
                    token_endpoint,
                    data={
                        "client_id": self.client_id,
                        "client_secret": self.client_secret,
                        "code": code,
                        "code_verifier": code_verifier,
                        "grant_type": "authorization_code",
                        "redirect_uri": self.redirect_uri,
                    },
                )

                response.raise_for_status()

        except httpx.HTTPError as exc:
            raise TokenEndpointError(
                "OIDC token exchange failed"
            ) from exc

        try:
            payload = response.json()

        except ValueError as exc:
            raise InvalidTokenResponseError(
                "OIDC token endpoint returned invalid JSON"
            ) from exc

        return validate_token_response(
            payload
        )

    # ========================================================
    # ID Token Verification
    # ========================================================

    async def verify_id_token(
        self,
        *,
        id_token: str,
        access_token: str,
        nonce: str,
    ) -> SocialIdentityClaims:
        """
        Verify the provider ID token.

        Delegates signature and claims validation to the
        shared OIDC verifier.
        """

        if not isinstance(id_token, str) or not id_token:
            raise ValueError(
                "OIDC ID token is required"
            )

        if not isinstance(nonce, str) or not nonce:
            raise ValueError(
                "OIDC nonce is required"
            )

        return await verify_oidc_id_token(
            id_token=id_token,
            access_token=access_token,
            nonce=nonce,
            client_id=self.client_id,
            discovery=self.discovery,
            key_cache=self.key_cache,
            expected_issuer=self.expected_issuer,
        )
    
# ============================================================
# Google OIDC Provider
# ============================================================

class GoogleOIDCProvider(OIDCProvider):
    """Google OpenID Connect provider."""

    def __init__(self) -> None:

        super().__init__(
            client_id=os.getenv(
                "GOOGLE_CLIENT_ID",
                "",
            ),
            client_secret=os.getenv(
                "GOOGLE_CLIENT_SECRET",
                "",
            ),
            redirect_uri=os.getenv(
                "GOOGLE_REDIRECT_URI",
                "",
            ),
            discovery_url=GOOGLE_DISCOVERY_URL,
            expected_issuer=GOOGLE_ISSUER,
            scopes="openid email profile",
        )

    @property
    def provider_name(self) -> SocialProviderName:
        return "google"


# ============================================================
# Microsoft Entra ID OIDC Provider
# ============================================================

class MicrosoftEntraOIDCProvider(OIDCProvider):
    """Microsoft Entra ID OpenID Connect provider."""

    def __init__(self) -> None:

        tenant = os.getenv(
            "MICROSOFT_TENANT_ID",
            "",
        ).strip()

        if not tenant:
            raise ValueError(
                "MICROSOFT_TENANT_ID is required"
            )

        expected_issuer = microsoft_expected_issuer(
            tenant
        )

        normalized_tenant = (
            expected_issuer
            .removeprefix(
                "https://login.microsoftonline.com/"
            )
            .removesuffix("/v2.0")
        )

        discovery_url = (
            "https://login.microsoftonline.com/"
            f"{normalized_tenant}/v2.0/"
            ".well-known/openid-configuration"
        )

        super().__init__(
            client_id=os.getenv(
                "MICROSOFT_CLIENT_ID",
                "",
            ),
            client_secret=os.getenv(
                "MICROSOFT_CLIENT_SECRET",
                "",
            ),
            redirect_uri=os.getenv(
                "MICROSOFT_REDIRECT_URI",
                "",
            ),
            discovery_url=discovery_url,
            expected_issuer=expected_issuer,
            scopes="openid email profile",
        )

        self.tenant = normalized_tenant

    @property
    def provider_name(self) -> SocialProviderName:
        return "microsoft"


# ============================================================
# Provider Adapter Factory
# ============================================================

def get_provider_adapter(
    provider_name: str,
) -> BaseOIDCProvider:
    """
    Return the configured OIDC provider adapter.

    Supported providers:
    - google
    - microsoft
    """

    if provider_name == "google":
        return GoogleOIDCProvider()

    if provider_name == "microsoft":
        return MicrosoftEntraOIDCProvider()

    raise ValueError(
        f"Unsupported social authentication provider: "
        f"'{provider_name}'"
    )