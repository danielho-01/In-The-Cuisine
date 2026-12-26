import base64
import hashlib
import hmac
import re
import secrets

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, NotRequired, TypedDict


SocialProviderName = Literal["google", "microsoft"]

PKCE_VERIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


class OIDCTokenResponse(TypedDict):
    """Validated fields from an OIDC token endpoint response."""

    access_token: str
    token_type: str
    id_token: str
    expires_in: NotRequired[int]
    refresh_token: NotRequired[str]
    scope: NotRequired[str]


@dataclass(frozen=True)
class SocialIdentityClaims:
    """Normalized identity information from a verified ID token."""

    issuer: str
    subject: str
    email: str | None
    # None means the provider did not supply this claim.
    email_verified: bool | None


class AuthenticationError(Exception):
    """Base class for authentication flow errors."""

class TokenEndpointError(AuthenticationError):
    """The token endpoint request failed or returned an error."""

class InvalidTokenResponseError(AuthenticationError):
    """The token endpoint response was malformed or incomplete."""


class IDTokenValidationError(AuthenticationError):
    """The ID token failed validation."""


class StateValidationError(AuthenticationError):
    """The callback state was missing, malformed, or did not match."""


def generate_login_values() -> tuple[str, str, str]:
    """Return fresh state, nonce, and PKCE verifier values for one login."""
    return (
        secrets.token_urlsafe(32),
        secrets.token_urlsafe(32),
        secrets.token_urlsafe(32),
    )


def pkce_s256_challenge(code_verifier: str) -> str:
    """Derive an S256 PKCE challenge from a valid code verifier."""
    if not isinstance(code_verifier, str):
        raise ValueError("PKCE code verifier must be a string")

    if not PKCE_VERIFIER_PATTERN.fullmatch(code_verifier):
        raise ValueError(
            "PKCE code verifier must contain 43-128 characters "
            "using only letters, digits, '-', '.', '_', or '~'"
        )

    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def validate_callback_state(
    expected_state: str,
    returned_state: str,
) -> None:
    """Raise if callback state is missing, non-ASCII, or does not match."""
    if not isinstance(expected_state, str) or not isinstance(returned_state, str):
        raise StateValidationError("Authentication state mismatch")

    if not expected_state or not returned_state:
        raise StateValidationError("Authentication state mismatch")

    try:
        expected_bytes = expected_state.encode("ascii")
        returned_bytes = returned_state.encode("ascii")
    except UnicodeEncodeError as exc:
        raise StateValidationError("Authentication state mismatch") from exc

    if not hmac.compare_digest(expected_bytes, returned_bytes):
        raise StateValidationError("Authentication state mismatch")


def _required_nonempty_string(
    payload: Mapping[str, object],
    field: str,
) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip:
        raise InvalidTokenResponseError(
            f"Token response field {field!r} must be a non-empty string"
        )
    return value


def validate_token_response(payload: object) -> OIDCTokenResponse:
    """
    Validate and normalize the token endpoint JSON response.

    This checks shape and basic types only. It does not verify the ID token.
    """
    if not isinstance(payload, Mapping):
        raise InvalidTokenResponseError("Token response must be a JSON object")

    access_token = _required_nonempty_string(payload, "access_token")
    token_type = _required_nonempty_string(payload, "token_type")
    id_token = _required_nonempty_string(payload, "id_token")

    if token_type.casefold() != "bearer":
        raise InvalidTokenResponseError(
            "Token response field 'token_type' must be 'Bearer'"
        )

    result: OIDCTokenResponse = {
        "access_token": access_token,
        "token_type": "Bearer",
        "id_token": id_token,
    }

    expires_in = payload.get("expires_in")
    if expires_in is not None:
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, int)
            or expires_in < 0
        ):
            raise InvalidTokenResponseError(
                "Token response field 'expires_in' must be a non-negative integer"
            )
        result["expires_in"] = expires_in

    for field in ("refresh_token", "scope"):
        value = payload.get(field)
        if value is not None:
            if not isinstance(value, str):
                raise InvalidTokenResponseError(
                    f"Token response field {field!r} must be a string"
                )
            result[field] = value

    return result


class BaseOIDCProvider(ABC):
    """Abstract interface for an OIDC authorization-code flow with PKCE."""

    @property
    @abstractmethod
    def provider_name(self) -> SocialProviderName:
        """Return the unique provider identifier."""
        raise NotImplementedError

    @abstractmethod
    async def get_authorization_url(
        self,
        *,
        state: str,
        nonce: str,
        code_verifier: str,
    ) -> str:
        """
        Build the authorization URL using lazily retrieved OIDC metadata.

        Retrieve and validate discovery metadata asynchronously,
        then construct the authorization URL with:
            - state
            - nonce
            - PKCE S256 challenge

        The discovery client should cache validated metadata.
        """
        raise NotImplementedError

    @abstractmethod
    async def exchange_code_for_tokens(
        self,
        *,
        code: str,
        code_verifier: str,
    ) -> OIDCTokenResponse:
        """
        Exchange the code using the configured token endpoint and redirect URI.

        Validate the HTTP response and its JSON shape before returning it.
        This does not replace ID-token verification.
        """
        raise NotImplementedError

    @abstractmethod
    async def verify_id_token(
        self,
        *,
        id_token: str,
        nonce: str,
    ) -> SocialIdentityClaims:
        """
        Return normalized claims only after successful ID-token validation.

        Validate the signature against trusted provider keys, restrict signing
        algorithms, and check issuer, audience, expiration, and nonce. Apply
        provider-specific checks, including azp where required. Treat an absent
        email_verified claim as unknown rather than verified.
        """
        raise NotImplementedError
