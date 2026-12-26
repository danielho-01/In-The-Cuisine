# backend\app\services\social_auth\discovery.py
import os

from urllib.parse import urlencode

import httpx

from .base import (
    BaseOIDCProvider,
    SocialProviderName,
    OIDCTokenResponse,
    SocialIdentityClaims,
    TokenEndpointError,
    InvalidTokenResponseError,
    IDTokenValidationError,
    pkce_s256_challenge,
    validate_token_response,
)

from .discovery import OIDCDiscoveryClient


# ---------------------------------------------------------
# Shared OIDC Provider
# ---------------------------------------------------------

class OIDCProvider(BaseOIDCProvider):
    """
    Shared implementation for OIDC authentication providers.

    Responsibilities:
        - Configuration validation
        - Lazy OIDC discovery
        - Authorization URL generation
        - PKCE S256 support
        - Authorization code exchange
        - Token response validation

    Provider-specific implementations supply:
        - Provider name
        - Discovery URL
        - OAuth scopes
        - ID token verification
    """

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        discovery_url: str,
        scopes: str,
    ) -> None:

        if not client_id:
            raise ValueError("OIDC client_id is required")

        if not redirect_uri:
            raise ValueError("OIDC redirect_uri is required")

        if not client_secret:
            raise ValueError("OIDC client_secret is required")

        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes

        self.discovery = OIDCDiscoveryClient(
            discovery_url
        )

    # -----------------------------------------------------
    # Authorization URL
    # -----------------------------------------------------

    async def get_authorization_url(
        self,
        *,
        state: str,
        nonce: str,
        code_verifier: str,
    ) -> str:
        """
        Generate an authorization URL using discovered metadata.

        Discovery metadata is fetched lazily and cached
        by OIDCDiscoveryClient.
        """

        metadata = await self.discovery.get_metadata()

        code_challenge = pkce_s256_challenge(
            code_verifier
        )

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

        authorization_endpoint = metadata[
            "authorization_endpoint"
        ]

        return (
            f"{authorization_endpoint}?"
            f"{urlencode(params)}"
        )

    # -----------------------------------------------------
    # Authorization Code Exchange
    # -----------------------------------------------------

    async def exchange_code_for_tokens(
        self,
        *,
        code: str,
        code_verifier: str,
    ) -> OIDCTokenResponse:
        """
        Exchange an authorization code for provider tokens.

        The response is validated before being returned.
        """

        metadata = await self.discovery.get_metadata()

        token_endpoint = metadata["token_endpoint"]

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

        return validate_token_response(payload)

    # -----------------------------------------------------
    # ID Token Verification
    # -----------------------------------------------------

    async def verify_id_token(
        self,
        *,
        id_token: str,
        nonce: str,
    ) -> SocialIdentityClaims:
        """
        Provider-specific ID token verification.

        Must be overridden by concrete providers.
        """

        raise IDTokenValidationError(
            "OIDC ID token verification is not implemented"
        )


# ---------------------------------------------------------
# Google OIDC Provider
# ---------------------------------------------------------

class GoogleOIDCProvider(OIDCProvider):
    """Google OpenID Connect authentication provider."""

    def __init__(self) -> None:

        super().__init__(
            client_id=os.getenv(
                "GOOGLE_CLIENT_ID", ""
            ),
            client_secret=os.getenv(
                "GOOGLE_CLIENT_SECRET", ""
            ),
            redirect_uri=os.getenv(
                "GOOGLE_REDIRECT_URI", ""
            ),
            discovery_url=(
                "https://accounts.google.com/"
                ".well-known/openid-configuration"
            ),
            scopes="openid email profile",
        )

    @property
    def provider_name(self) -> SocialProviderName:
        return "google"


# ---------------------------------------------------------
# Microsoft Entra ID OIDC Provider
# ---------------------------------------------------------

class MicrosoftEntraOIDCProvider(OIDCProvider):
    """Microsoft Entra ID OpenID Connect authentication provider."""

    def __init__(self) -> None:

        tenant = os.getenv(
            "MICROSOFT_TENANT_ID",
            "common",
        )

        discovery_url = (
            f"https://login.microsoftonline.com/"
            f"{tenant}/v2.0/.well-known/openid-configuration"
        )

        super().__init__(
            client_id=os.getenv(
                "MICROSOFT_CLIENT_ID", ""
            ),
            client_secret=os.getenv(
                "MICROSOFT_CLIENT_SECRET", ""
            ),
            redirect_uri=os.getenv(
                "MICROSOFT_REDIRECT_URI", ""
            ),
            discovery_url=discovery_url,
            scopes="openid email profile",
        )

        self.tenant = tenant

    @property
    def provider_name(self) -> SocialProviderName:
        return "microsoft"