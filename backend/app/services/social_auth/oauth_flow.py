"""
OAuth 2.0 / OpenID Connect authorization flow service.

Supports:
- Google OpenID Connect
- Microsoft Entra ID
- Authorization Code Flow with PKCE S256
- OIDC nonce generation and verification
- Redis-backed OAuth transactions
- Atomic transaction validation and consumption
- State-specific browser-binding security

This service orchestrates OAuth authentication.

Provider-specific operations are delegated to OIDCProvider.
HTTP redirects and application sessions are handled elsewhere.
"""

import base64
import hashlib
import json
import secrets

from typing import Any, Dict, Optional, Tuple

from app.core.redis import async_redis_client

from .providers import (
    SocialUser,
    get_provider_adapter,
)


# ============================================================
# Atomic OAuth transaction consumption
# ============================================================

CONSUME_OAUTH_TRANSACTION_SCRIPT = """
local key = KEYS[1]

local expected_browser_hash = ARGV[1]
local expected_provider = ARGV[2]
local expected_redirect_uri = ARGV[3]

local raw = redis.call("GET", key)

if not raw then
    return nil
end

local ok, transaction = pcall(cjson.decode, raw)

if not ok or type(transaction) ~= "table" then
    return nil
end

if transaction.browser_secret_hash ~= expected_browser_hash then
    return nil
end

if transaction.provider_name ~= expected_provider then
    return nil
end

if transaction.redirect_uri ~= expected_redirect_uri then
    return nil
end

-- Ensure required transaction values exist before consumption.
if type(transaction.code_verifier) ~= "string"
    or transaction.code_verifier == "" then
    return nil
end

if type(transaction.nonce) ~= "string"
    or transaction.nonce == "" then
    return nil
end

-- Consume only after validation succeeds.
redis.call("DEL", key)

return raw
"""


# ============================================================
# Exceptions
# ============================================================

class OAuthFlowError(Exception):
    """Base exception for OAuth flow failures."""


class InvalidOAuthStateError(OAuthFlowError):
    """OAuth state is missing, invalid, expired, or consumed."""


class MissingAuthorizationCodeError(OAuthFlowError):
    """The provider callback did not include an authorization code."""


class ProviderMismatchError(OAuthFlowError):
    """The callback provider does not match the OAuth transaction."""


class RedirectURIMismatchError(OAuthFlowError):
    """The configured provider redirect URI does not match the flow."""


# ============================================================
# OAuth Flow Service
# ============================================================

class OAuthFlowService:
    """
    Manage OAuth authorization-code transactions.

    Responsibilities:
    - Generate cryptographically secure OAuth parameters.
    - Generate PKCE S256 verifiers and challenges.
    - Store temporary OAuth transactions in Redis.
    - Validate browser binding before transaction consumption.
    - Enforce single-use OAuth transactions.
    - Delegate token exchange and verification to providers.
    """

    TRANSACTION_TTL_SECONDS = 600

    def __init__(self, redis_client=None):
        self.redis = (
            redis_client
            if redis_client is not None
            else async_redis_client
        )

    # --------------------------------------------------------
    # Secure random token generation
    # --------------------------------------------------------

    @staticmethod
    def _token() -> str:
        return secrets.token_urlsafe(32)

    @classmethod
    def generate_state(cls) -> str:
        return cls._token()

    @classmethod
    def generate_nonce(cls) -> str:
        return cls._token()

    @classmethod
    def generate_browser_secret(cls) -> str:
        return cls._token()

    # --------------------------------------------------------
    # PKCE S256 generation
    # --------------------------------------------------------

    @staticmethod
    def generate_pkce_pair() -> Tuple[str, str]:
        """
        Generate a PKCE verifier and its S256 challenge.
        """

        verifier = secrets.token_urlsafe(64)

        digest = hashlib.sha256(
            verifier.encode("utf-8")
        ).digest()

        challenge = (
            base64.urlsafe_b64encode(digest)
            .rstrip(b"=")
            .decode("ascii")
        )

        return verifier, challenge

    # --------------------------------------------------------
    # Redirect URI validation
    # --------------------------------------------------------

    @staticmethod
    def _validate_redirect_uri(
        adapter,
        redirect_uri: str,
    ) -> None:
        """
        Ensure the provider and OAuth flow use the same
        registered redirect URI.
        """

        if (
            not isinstance(redirect_uri, str)
            or not redirect_uri.strip()
        ):
            raise RedirectURIMismatchError(
                "OAuth redirect URI is required."
            )

        if adapter.redirect_uri != redirect_uri:
            raise RedirectURIMismatchError(
                "OIDC redirect URI configuration mismatch."
            )

    # --------------------------------------------------------
    # Initiate authorization flow
    # --------------------------------------------------------

    async def get_authorization_endpoint_data(
        self,
        provider_name: str,
        redirect_uri: str,
    ) -> Dict[str, str]:
        """
        Generate authorization URL and store OAuth transaction.
        """

        # 1. Retrieve configured provider.
        adapter = get_provider_adapter(
            provider_name
        )

        # 2. Validate redirect URI consistency.
        self._validate_redirect_uri(
            adapter,
            redirect_uri,
        )

        # 3. Generate OAuth security parameters.
        state = self.generate_state()
        nonce = self.generate_nonce()

        verifier, _challenge = (
            self.generate_pkce_pair()
        )

        browser_secret = (
            self.generate_browser_secret()
        )

        # 4. Generate authorization URL using provider interface.
        #
        # OIDCProvider derives the PKCE S256 challenge
        # from the supplied verifier.
        auth_url = await adapter.get_authorization_url(
            state=state,
            nonce=nonce,
            code_verifier=verifier,
        )

        # 5. Store temporary OAuth transaction.
        transaction = {
            "provider_name": provider_name,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "nonce": nonce,
            "browser_secret_hash": self._hash(
                browser_secret
            ),
        }

        await self.redis.setex(
            f"oauth_txn:{state}",
            self.TRANSACTION_TTL_SECONDS,
            json.dumps(transaction),
        )

        return {
            "auth_url": auth_url,
            "state": state,
            "browser_secret": browser_secret,
        }

    # --------------------------------------------------------
    # Handle provider callback
    # --------------------------------------------------------

    async def handle_provider_callback(
        self,
        provider_name: str,
        code: str,
        state: str,
        redirect_uri: str,
        browser_secret: Optional[str] = None,
    ) -> Tuple[SocialUser, str]:
        """
        Validate and consume an OAuth transaction.

        Then exchange the authorization code and verify
        the provider ID token.
        """

        # 1. Validate callback parameters.
        if not isinstance(code, str) or not code.strip():
            raise MissingAuthorizationCodeError(
                "Authorization code missing from provider callback."
            )

        if not isinstance(state, str) or not state:
            raise InvalidOAuthStateError(
                "OAuth state parameter missing from callback."
            )

        if (
            not isinstance(browser_secret, str)
            or not browser_secret
        ):
            raise InvalidOAuthStateError(
                "Browser binding secret missing or invalid."
            )

        # 2. Retrieve provider configuration.
        adapter = get_provider_adapter(
            provider_name
        )

        # 3. Verify redirect URI consistency.
        self._validate_redirect_uri(
            adapter,
            redirect_uri,
        )

        # 4. Atomically validate and consume transaction.
        raw_transaction = await self.redis.eval(
            CONSUME_OAUTH_TRANSACTION_SCRIPT,
            1,
            f"oauth_txn:{state}",
            self._hash(browser_secret),
            provider_name,
            redirect_uri,
        )

        if not raw_transaction:
            raise InvalidOAuthStateError(
                "OAuth transaction expired, invalid, or already consumed."
            )

        # 5. Decode validated transaction.
        transaction = self._decode_transaction(
            raw_transaction
        )

        verifier = self._required_string(
            transaction,
            "code_verifier",
        )

        nonce = self._required_string(
            transaction,
            "nonce",
        )

        # 6. Exchange authorization code for provider tokens.
        tokens = await adapter.exchange_code_for_tokens(
            code=code,
            code_verifier=verifier,
        )

        # 7. Verify ID token signature and claims.
        id_token = tokens.get("id_token")
        access_token = tokens.get("access_token")
        
        if not isinstance(id_token, str) or not id_token:
            raise OAuthFlowError(
                "OIDC token response does not contain a valid ID token."
            )
        
        if not isinstance(access_token, str) or not access_token:
            raise OAuthFlowError(
                "OIDC token response does not contain a valid access token."
            )

        if not isinstance(id_token, str) or not id_token:
            raise OAuthFlowError(
                "OIDC token response does not contain a valid ID token."
            )

        # 8. Verify ID token signature and claims.
        social_user = await adapter.verify_id_token(
            id_token=id_token,
            access_token=access_token,
            nonce=nonce,
        )
        
        # Preserve existing router return contract.
        return social_user, nonce

    # --------------------------------------------------------
    # Hash browser-binding secret
    # --------------------------------------------------------

    @staticmethod
    def _hash(value: str) -> str:
        return hashlib.sha256(
            value.encode("utf-8")
        ).hexdigest()

    # --------------------------------------------------------
    # Decode Redis transaction
    # --------------------------------------------------------

    @staticmethod
    def _decode_transaction(
        raw: Any,
    ) -> Dict[str, Any]:
        try:
            transaction = json.loads(
                raw
            )

        except (
            json.JSONDecodeError,
            TypeError,
            UnicodeDecodeError,
        ) as exc:
            raise InvalidOAuthStateError(
                "OAuth transaction payload is malformed."
            ) from exc

        if not isinstance(transaction, dict):
            raise InvalidOAuthStateError(
                "OAuth transaction payload has an invalid structure."
            )

        return transaction

    # --------------------------------------------------------
    # Validate transaction fields
    # --------------------------------------------------------

    @staticmethod
    def _required_string(
        transaction: Dict[str, Any],
        key: str,
    ) -> str:
        value = transaction.get(
            key
        )

        if (
            not isinstance(value, str)
            or not value
        ):
            raise InvalidOAuthStateError(
                "OAuth transaction contains an invalid "
                f"{key.replace('_', ' ')}."
            )

        return value