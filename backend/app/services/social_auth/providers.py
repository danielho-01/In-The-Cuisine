# backend/app/services/social_auth/providers.py
import os
import httpx
from urllib.parse import urlencode
from typing import Any

from .base import (
    BaseOIDCProvider,
    SocialProviderName,
    OIDCTokenResponse,
    SocialIdentityClaims,
    pkce_s256_challenge,
    validate_token_response,
)
from .discovery import OIDCDiscoveryClient

class GoogleOIDCProvider(BaseOIDCProvider):
    def __init__(self) -> None:
        self.client_id = os.getenv("GOOGLE_CLIENT_ID", "")
        self.client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "")
        self.redirect_uri = os.getenv("GOOGLE_REDIRECT_URI", "")
        self.discovery = OIDCDiscoveryClient(
            "https://accounts.google.com/.well-known/openid-configuration"
        )

    @property
    def provider_name(self) -> SocialProviderName:
        return "google"

    def get_authorization_url(
        self, *, state: str, nonce: str, code_verifier: str
    ) -> str:
        code_challenge = pkce_s256_challenge(code_verifier)
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"

    async def exchange_code_for_tokens(
        self, *, code: str, code_verifier: str
    ) -> OIDCTokenResponse:
        metadata = await self.discovery.get_metadata()
        token_endpoint = metadata["token_endpoint"]

        async with httpx.AsyncClient(timeout=10.0) as client:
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
            return validate_token_response(response.json())

    async def verify_id_token(
        self, *, id_token: str, nonce: str
    ) -> SocialIdentityClaims:
        # Handled in Step 7 using JWKS public keys fetched from metadata["jwks_uri"]
        pass


class MicrosoftEntraOIDCProvider(BaseOIDCProvider):
    def __init__(self) -> None:
        self.client_id = os.getenv("MICROSOFT_CLIENT_ID", "")
        self.client_secret = os.getenv("MICROSOFT_CLIENT_SECRET", "")
        self.redirect_uri = os.getenv("MICROSOFT_REDIRECT_URI", "")
        # Using 'common' tenant to support both multi-tenant work accounts and personal Microsoft accounts
        tenant = os.getenv("MICROSOFT_TENANT_ID", "common")
        self.discovery = OIDCDiscoveryClient(
            f"https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration"
        )

    @property
    def provider_name(self) -> SocialProviderName:
        return "microsoft"

    def get_authorization_url(
        self, *, state: str, nonce: str, code_verifier: str
    ) -> str:
        code_challenge = pkce_s256_challenge(code_verifier)
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": "openid email profile User.Read",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "response_mode": "query",
        }
        # We can also fetch the authorization endpoint dynamically or construct it directly
        return f"https://login.microsoftonline.com/common/oauth2/v2.0/authorize?{urlencode(params)}"

    async def exchange_code_for_tokens(
        self, *, code: str, code_verifier: str
    ) -> OIDCTokenResponse:
        metadata = await self.discovery.get_metadata()
        token_endpoint = metadata["token_endpoint"]

        async with httpx.AsyncClient(timeout=10.0) as client:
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
            return validate_token_response(response.json())

    async def verify_id_token(
        self, *, id_token: str, nonce: str
    ) -> SocialIdentityClaims:
        # Handled in Step 7 using JWKS public keys fetched from metadata["jwks_uri"]
        pass