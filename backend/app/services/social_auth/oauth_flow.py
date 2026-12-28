# backend/app/services/social_auth/oauth_flow.py

import base64
import hashlib
import json
import secrets
from typing import Tuple, Dict, Any, Optional

from app.core.redis import async_redis_client
from .providers import get_provider_adapter, SocialUser


class OAuthFlowError(Exception):
    """Base exception for OAuth flow failures."""
    pass


class InvalidOAuthStateError(OAuthFlowError):
    """Raised when OAuth state validation fails, or transaction is expired/invalid."""
    pass


class MissingAuthorizationCodeError(OAuthFlowError):
    """Raised when the authorization code is missing from the callback."""
    pass


class ProviderMismatchError(OAuthFlowError):
    """Raised when the callback provider does not match the initiating transaction."""
    pass


class OAuthFlowService:
    """
    Orchestrates the OAuth2 / OIDC authorization code flow with PKCE,
    OIDC nonce protection, browser-binding, and Redis GETDEL atomic single-use transactions.
    """

    TRANSACTION_TTL_SECONDS = 600  # 10 minutes transaction window

    def __init__(self, redis_client=None):
        self.redis = redis_client if redis_client is not None else async_redis_client

    @staticmethod
    def generate_state() -> str:
        return secrets.token_urlsafe(32)

    @staticmethod
    def generate_nonce() -> str:
        return secrets.token_urlsafe(32)

    @staticmethod
    def generate_browser_secret() -> str:
        return secrets.token_urlsafe(32)

    @staticmethod
    def generate_pkce_pair() -> Tuple[str, str]:
        code_verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("utf-8")
        return code_verifier, code_challenge

    async def get_authorization_endpoint_data(
        self, provider_name: str, redirect_uri: str
    ) -> Dict[str, str]:
        adapter = get_provider_adapter(provider_name)
        state = self.generate_state()
        nonce = self.generate_nonce()
        code_verifier, code_challenge = self.generate_pkce_pair()
        browser_secret = self.generate_browser_secret()

        browser_secret_hash = hashlib.sha256(browser_secret.encode("utf-8")).hexdigest()

        auth_url = await adapter.get_auth_url(
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            redirect_uri=redirect_uri
        )

        transaction_data = {
            "provider_name": provider_name,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
            "nonce": nonce,
            "browser_secret_hash": browser_secret_hash,
        }

        redis_key = f"oauth_txn:{state}"
        await self.redis.setex(
            redis_key,
            self.TRANSACTION_TTL_SECONDS,
            json.dumps(transaction_data)
        )

        return {
            "auth_url": auth_url,
            "state": state,
            "browser_secret": browser_secret,
        }

    async def handle_provider_callback(
        self,
        provider_name: str,
        code: str,
        state: str,
        redirect_uri: str,
        browser_secret: Optional[str] = None
    ) -> Tuple[SocialUser, str]:
        if not code:
            raise MissingAuthorizationCodeError("Authorization code missing from provider callback.")

        if not state:
            raise InvalidOAuthStateError("OAuth state parameter missing from callback.")

        # Validate browser secret type immediately
        if not isinstance(browser_secret, str) or not browser_secret:
            raise InvalidOAuthStateError("Browser binding secret missing or invalid.")

        redis_key = f"oauth_txn:{state}"

        # Atomic retrieval and deletion using Redis GETDEL
        raw_txn = await self.redis.getdel(redis_key)
        if not raw_txn:
            raise InvalidOAuthStateError(
                "OAuth transaction expired, invalid, or already consumed (replay attempt blocked)."
            )

        try:
            txn = json.loads(raw_txn)
        except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
            raise InvalidOAuthStateError("OAuth transaction payload is malformed.")

        # Validate decoded Redis payload structure
        if not isinstance(txn, dict):
            raise InvalidOAuthStateError("OAuth transaction payload has an invalid structure.")

        code_verifier = txn.get("code_verifier")
        expected_nonce = txn.get("nonce")
        stored_browser_secret_hash = txn.get("browser_secret_hash")

        if not isinstance(code_verifier, str) or not code_verifier:
            raise InvalidOAuthStateError("OAuth transaction contains an invalid PKCE verifier.")
        if not isinstance(expected_nonce, str) or not expected_nonce:
            raise InvalidOAuthStateError("OAuth transaction contains an invalid OIDC nonce.")
        if not isinstance(stored_browser_secret_hash, str) or not stored_browser_secret_hash:
            raise InvalidOAuthStateError("OAuth transaction contains an invalid browser binding.")

        # 1. Enforce Browser Binding via Cookie Secret Verification
        computed_browser_secret_hash = hashlib.sha256(browser_secret.encode("utf-8")).hexdigest()
        if not secrets.compare_digest(computed_browser_secret_hash, stored_browser_secret_hash):
            raise InvalidOAuthStateError("Browser binding verification failed. Potential session swapping detected.")

        # 2. Enforce Provider Binding
        if txn.get("provider_name") != provider_name:
            raise ProviderMismatchError("OAuth provider mismatch.")

        # 3. Enforce Redirect URI Binding
        if txn.get("redirect_uri") != redirect_uri:
            raise InvalidOAuthStateError("Redirect URI mismatch detected.")

        # 4. Delegate token exchange and claim validation to provider adapter
        adapter = get_provider_adapter(provider_name)
        social_user = await adapter.handle_callback(
            code=code,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
            expected_nonce=expected_nonce
        )

        return social_user, expected_nonce