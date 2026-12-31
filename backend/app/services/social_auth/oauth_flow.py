"""
OAuth 2.0 / OpenID Connect authorization flow service.

Supports:
- Google OpenID Connect.
- Microsoft Entra ID.
- Authorization Code Flow with PKCE S256.
- OIDC nonce generation and verification.
- Redis-backed OAuth transactions.
- Atomic transaction validation and consumption.
- State-specific browser-binding security.
- Provider-specific callback URI generation.
- Explicit account linking flow metadata ("login" vs. "link").

Responsibilities:
- Generate secure OAuth authorization parameters.
- Resolve the configured provider adapter.
- Construct provider-specific callback URIs.
- Validate redirect URI configuration.
- Store OAuth transactions in Redis.
- Validate and consume transactions atomically.
- Delegate authorization-code exchange.
- Delegate ID-token verification.

HTTP redirects and application sessions are handled by
the social authentication router.
"""

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import secrets
from typing import Any, Literal

from app.core.redis import async_redis_client

from .providers import (
    SocialUser,
    get_provider_adapter,
)

# ============================================================
# Configuration
# ============================================================

FlowMode = Literal["login", "link"]

SUPPORTED_PROVIDERS = frozenset({
    "google",
    "microsoft",
})

OAUTH_CALLBACK_BASE_URL = os.getenv(
    "OAUTH_CALLBACK_BASE_URL",
    "http://localhost:8000/auth/social/callback",
).rstrip("/")


# ============================================================
# Atomic OAuth Transaction Consumption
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

if type(transaction.code_verifier) ~= "string"
    or transaction.code_verifier == "" then
    return nil
end

if type(transaction.nonce) ~= "string"
    or transaction.nonce == "" then
    return nil
end

redis.call("DEL", key)

return raw
"""


# ============================================================
# Exceptions
# ============================================================

class OAuthFlowError(Exception):
    """Base exception for OAuth authorization flow failures."""


class InvalidOAuthStateError(OAuthFlowError):
    """OAuth state is invalid, expired, or already consumed."""


class MissingAuthorizationCodeError(OAuthFlowError):
    """The provider callback did not include an authorization code."""


class ProviderMismatchError(OAuthFlowError):
    """The callback provider does not match the stored transaction."""


class RedirectURIMismatchError(OAuthFlowError):
    """The callback URI does not match trusted provider configuration."""


# ============================================================
# OAuth Flow Service
# ============================================================

class OAuthFlowService:
    """
    Manage secure OAuth authorization-code transactions.

    Security responsibilities:
- Generate cryptographically secure OAuth parameters.
- Generate PKCE S256 verifier/challenge pairs.
- Validate provider-specific callback URIs.
- Store hashed browser-binding secrets.
- Store flow mode and binding context for account linking.
- Atomically validate and consume OAuth transactions.
- Enforce single-use authorization state.
- Delegate ID-token verification to trusted adapters.
    """

    TRANSACTION_TTL_SECONDS = 600

    def __init__(
        self,
        redis_client=None,
    ):
        """
        Initialize the OAuth flow service.

        Args:
            redis_client: Asynchronous Redis client.
                Defaults to the shared application Redis client.
        """

        self.redis = (
            redis_client
            if redis_client is not None
            else async_redis_client
        )

    # --------------------------------------------------------
    # Provider Validation
    # --------------------------------------------------------

    @staticmethod
    def _validate_provider(
        provider_name: str,
    ) -> str:
        """
        Validate the requested OAuth provider.

        Args:
            provider_name: Provider identifier.

        Returns:
            str: Validated provider name.

        Raises:
            OAuthFlowError: If the provider is unsupported.
        """

        if provider_name not in SUPPORTED_PROVIDERS:
            raise OAuthFlowError(
                "Unsupported social authentication provider."
            )

        return provider_name

    # --------------------------------------------------------
    # Provider-Specific Callback URI
    # --------------------------------------------------------

    @classmethod
    def get_callback_uri(
        cls,
        provider_name: str,
    ) -> str:
        """
        Construct the trusted callback URI for a provider.

        Args:
            provider_name: Either 'google' or 'microsoft'.

        Returns:
            str: Provider-specific callback URI.

        Examples:
            Google:
                http://localhost:8000/auth/social/callback/google

            Microsoft:
                http://localhost:8000/auth/social/callback/microsoft

        Security:
            Provider names are validated against an explicit allowlist.
            Arbitrary redirect URI paths are not accepted.
        """

        provider = cls._validate_provider(
            provider_name
        )

        return (
            f"{OAUTH_CALLBACK_BASE_URL}/{provider}"
        )

    # --------------------------------------------------------
    # Secure Token Generation
    # --------------------------------------------------------

    @staticmethod
    def _token() -> str:
        """Generate a cryptographically secure random token."""

        return secrets.token_urlsafe(32)

    @classmethod
    def generate_state(cls) -> str:
        """Generate a cryptographically secure OAuth state."""

        return cls._token()

    @classmethod
    def generate_nonce(cls) -> str:
        """Generate a cryptographically secure OIDC nonce."""

        return cls._token()

    @classmethod
    def generate_browser_secret(cls) -> str:
        """Generate a secure browser-binding secret."""

        return cls._token()

    # --------------------------------------------------------
    # PKCE S256 Generation
    # --------------------------------------------------------

    @staticmethod
    def generate_pkce_pair() -> tuple[str, str]:
        """
        Generate a PKCE verifier and S256 challenge.

        Returns:
            tuple[str, str]:
                The PKCE verifier and its SHA-256 challenge.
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
    # Redirect URI Validation
    # --------------------------------------------------------

    @classmethod
    def _validate_redirect_uri(
        cls,
        adapter,
        provider_name: str,
        redirect_uri: str,
    ) -> None:
        """
        Validate the callback URI against trusted configuration.

        Args:
            adapter: Configured OIDC provider adapter.
            provider_name: Validated provider identifier.
            redirect_uri: Callback URI supplied by the caller.

        Raises:
            RedirectURIMismatchError:
                If the callback URI differs from the configured URI.

        Security:
            Both the application-generated callback URI and
            provider adapter configuration must match exactly.
        """

        expected_uri = cls.get_callback_uri(
            provider_name
        )

        if (
            not isinstance(redirect_uri, str)
            or not redirect_uri.strip()
        ):
            raise RedirectURIMismatchError(
                "OAuth redirect URI is required."
            )

        if redirect_uri != expected_uri:
            raise RedirectURIMismatchError(
                "OAuth callback URI does not match the provider."
            )

        if adapter.redirect_uri != expected_uri:
            raise RedirectURIMismatchError(
                "OIDC provider redirect URI configuration mismatch."
            )

    # --------------------------------------------------------
    # Reauthentication Timestamp Validation
    # --------------------------------------------------------

    @staticmethod
    def _normalize_reauth_timestamp(
        reauthenticated_at: datetime | str | None,
    ) -> str:
        """Validate and normalize a timezone-aware reauthentication timestamp to UTC ISO-8601."""

        if isinstance(reauthenticated_at, datetime):
            dt = reauthenticated_at
        elif isinstance(reauthenticated_at, str) and reauthenticated_at.strip():
            try:
                dt = datetime.fromisoformat(reauthenticated_at)
            except ValueError as exc:
                raise OAuthFlowError(
                    "Invalid reauthentication timestamp format."
                ) from exc
        else:
            raise OAuthFlowError(
                "Recent reauthentication timestamp is required for account linking."
            )

        if dt.tzinfo is None or dt.utcoffset() is None:
            raise OAuthFlowError(
                "Reauthentication timestamp must include timezone information."
            )

        return dt.astimezone(timezone.utc).isoformat()

    @staticmethod
    def _parse_reauth_timestamp(
        raw_value: Any,
    ) -> datetime:
        """Parse a stored UTC ISO-8601 reauthentication timestamp from Redis."""

        if not isinstance(raw_value, str) or not raw_value:
            raise InvalidOAuthStateError(
                "OAuth link transaction is missing reauthentication timestamp."
            )

        try:
            parsed = datetime.fromisoformat(raw_value)
        except ValueError as exc:
            raise InvalidOAuthStateError(
                "OAuth link transaction has an invalid reauthentication timestamp."
            ) from exc

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise InvalidOAuthStateError(
                "OAuth link transaction timestamp is missing timezone info."
            )

        return parsed.astimezone(timezone.utc)

    # --------------------------------------------------------
    # Initiate Authorization Flow
    # --------------------------------------------------------

    async def get_authorization_endpoint_data(
        self,
        provider_name: str,
        redirect_uri: str | None = None,
        *,
        mode: FlowMode = "login",
        link_user_id: int | None = None,
        reauthenticated_at: datetime | str | None = None,
    ) -> dict[str, str]:
        """
        Generate an OAuth authorization URL and persist the transaction.

        Args:
            provider_name: Google or Microsoft provider identifier.
            redirect_uri: Optional callback URI supplied by the router.
            mode: OAuth flow mode ('login' or 'link').
            link_user_id: Authenticated target user ID when mode is 'link'.
            reauthenticated_at: UTC reauthentication timestamp when mode is 'link'.

        Returns:
            dict:
                auth_url: Provider authorization URL.
                state: Secure OAuth state.
                browser_secret: Browser-binding secret.

        Raises:
            OAuthFlowError: If provider, mode, or link parameters are invalid.
            RedirectURIMismatchError: If callback configuration differs.

        Security:
            The browser secret is stored in Redis only as a hash.
            The PKCE verifier and nonce are stored server-side.
            Link target user ID and reauthentication time are bound to the state.
        """

        if mode not in ("login", "link"):
            raise OAuthFlowError(
                "Unsupported OAuth flow mode."
            )

        normalized_user_id: int | None = None
        normalized_reauth_at: str | None = None

        if mode == "link":
            if (
                isinstance(link_user_id, bool)
                or not isinstance(link_user_id, int)
                or link_user_id <= 0
            ):
                raise OAuthFlowError(
                    "A valid authenticated user ID is required when mode is 'link'."
                )
            normalized_user_id = link_user_id
            normalized_reauth_at = self._normalize_reauth_timestamp(
                reauthenticated_at
            )
        elif link_user_id is not None or reauthenticated_at is not None:
            raise OAuthFlowError(
                "Link metadata cannot be provided when mode is 'login'."
            )

        provider = self._validate_provider(
            provider_name
        )

        adapter = get_provider_adapter(
            provider
        )

        expected_uri = self.get_callback_uri(
            provider
        )

        callback_uri = (
            redirect_uri
            if redirect_uri is not None
            else expected_uri
        )

        self._validate_redirect_uri(
            adapter,
            provider,
            callback_uri,
        )

        state = self.generate_state()
        nonce = self.generate_nonce()

        verifier, _challenge = (
            self.generate_pkce_pair()
        )

        browser_secret = (
            self.generate_browser_secret()
        )

        auth_url = await adapter.get_authorization_url(
            state=state,
            nonce=nonce,
            code_verifier=verifier,
        )

        transaction = {
            "mode": mode,
            "link_user_id": normalized_user_id,
            "reauthenticated_at": normalized_reauth_at,
            "provider_name": provider,
            "redirect_uri": callback_uri,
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
    # Handle Provider Callback
    # --------------------------------------------------------

    async def handle_provider_callback(
        self,
        provider_name: str,
        code: str,
        state: str,
        redirect_uri: str | None = None,
        browser_secret: str | None = None,
    ) -> tuple[SocialUser, str, dict[str, Any]]:
        """
        Validate and consume an OAuth transaction.

        Args:
            provider_name: OAuth provider identifier.
            code: Authorization code returned by the provider.
            state: OAuth state returned by the provider.
            redirect_uri: Optional provider callback URI.
            browser_secret: State-bound browser secret.

        Returns:
            tuple:
                Verified social identity, expected OIDC nonce, and
                flow context dict containing 'mode', 'link_user_id',
                and 'reauthenticated_at'.

        Raises:
            MissingAuthorizationCodeError: Missing authorization code.
            InvalidOAuthStateError: Invalid or consumed transaction.
            RedirectURIMismatchError: Invalid callback URI.

        Security:
            The Redis transaction is consumed only after its
            browser binding, provider, and redirect URI match.
        """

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

        provider = self._validate_provider(
            provider_name
        )

        adapter = get_provider_adapter(
            provider
        )

        expected_uri = self.get_callback_uri(
            provider
        )

        callback_uri = (
            redirect_uri
            if redirect_uri is not None
            else expected_uri
        )

        self._validate_redirect_uri(
            adapter,
            provider,
            callback_uri,
        )

        raw_transaction = await self.redis.eval(
            CONSUME_OAUTH_TRANSACTION_SCRIPT,
            1,
            f"oauth_txn:{state}",
            self._hash(browser_secret),
            provider,
            callback_uri,
        )

        if not raw_transaction:
            raise InvalidOAuthStateError(
                "OAuth transaction expired, invalid, or already consumed."
            )

        transaction = self._decode_transaction(
            raw_transaction
        )

        raw_mode = transaction.get("mode", "login")
        if raw_mode not in ("login", "link"):
            raise InvalidOAuthStateError(
                "OAuth transaction contains an invalid flow mode."
            )
        mode: FlowMode = raw_mode

        link_user_id: int | None = None
        reauthenticated_at: datetime | None = None

        if mode == "link":
            raw_user_id = transaction.get("link_user_id")
            if (
                isinstance(raw_user_id, bool)
                or not isinstance(raw_user_id, int)
                or raw_user_id <= 0
            ):
                raise InvalidOAuthStateError(
                    "OAuth link transaction is missing a valid user ID."
                )
            link_user_id = raw_user_id
            reauthenticated_at = self._parse_reauth_timestamp(
                transaction.get("reauthenticated_at")
            )

        verifier = self._required_string(
            transaction,
            "code_verifier",
        )

        nonce = self._required_string(
            transaction,
            "nonce",
        )

        tokens = await adapter.exchange_code_for_tokens(
            code=code,
            code_verifier=verifier,
        )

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

        social_user = await adapter.verify_id_token(
            id_token=id_token,
            access_token=access_token,
            nonce=nonce,
        )

        flow_context: dict[str, Any] = {
            "mode": mode,
            "link_user_id": link_user_id,
            "reauthenticated_at": reauthenticated_at,
        }

        return social_user, nonce, flow_context

    # --------------------------------------------------------
    # Hash Browser-Binding Secret
    # --------------------------------------------------------

    @staticmethod
    def _hash(value: str) -> str:
        """
        Hash the browser-binding secret using SHA-256.

        Args:
            value: Raw browser-binding secret.

        Returns:
            str: SHA-256 hexadecimal digest.
        """

        return hashlib.sha256(
            value.encode("utf-8")
        ).hexdigest()

    # --------------------------------------------------------
    # Decode Redis Transaction
    # --------------------------------------------------------

    @staticmethod
    def _decode_transaction(
        raw: Any,
    ) -> dict[str, Any]:
        """
        Decode a Redis OAuth transaction.

        Args:
            raw: Serialized JSON transaction.

        Returns:
            dict: Validated transaction structure.

        Raises:
            InvalidOAuthStateError:
                If the payload is malformed or not a dictionary.
        """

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
    # Validate Transaction Fields
    # --------------------------------------------------------

    @staticmethod
    def _required_string(
        transaction: dict[str, Any],
        key: str,
    ) -> str:
        """
        Retrieve a required non-empty OAuth transaction field.

        Args:
            transaction: Decoded OAuth transaction.
            key: Required transaction field.

        Returns:
            str: Validated field value.

        Raises:
            InvalidOAuthStateError:
                If the field is missing or invalid.
        """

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