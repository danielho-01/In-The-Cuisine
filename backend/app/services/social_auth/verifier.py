# backend/app/services/social_auth/verifier.py
import asyncio
import hmac
import re
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

import httpx
from jose import JWTError, jwt

from .base import (
    IDTokenValidationError,
    SocialIdentityClaims,
)
from .discovery import OIDCDiscoveryClient

# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

ALLOWED_ALGORITHMS = ["RS256"]

MICROSOFT_ISSUER_PATTERN = re.compile(
    r"^https://login\.microsoftonline\.com/"
    r"([0-9a-fA-F-]{36})/v2\.0$"
)


# ---------------------------------------------------------
# JWKS Cache
# ---------------------------------------------------------

class JWKSKeyCache:
    """
    Fetch and cache trusted OIDC signing keys.

    Features:
        - Configurable cache expiration
        - Concurrent request protection
        - Explicit refresh for key rotation
        - JWKS response validation
    """

    def __init__(
        self,
        discovery: OIDCDiscoveryClient,
        ttl_seconds: int = 3600,
    ) -> None:

        if ttl_seconds <= 0:
            raise ValueError(
                "JWKS cache TTL must be positive"
            )

        self.discovery = discovery
        self.ttl_seconds = ttl_seconds

        self._keys: list[dict[str, Any]] | None = None
        self._fetched_at = 0.0

        self._lock = asyncio.Lock()

    async def get_keys(
        self,
        *,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        """Return cached keys or fetch fresh JWKS."""

        async with self._lock:

            now = time.monotonic()

            cache_valid = (
                self._keys is not None
                and now - self._fetched_at
                < self.ttl_seconds
            )

            if cache_valid and not force_refresh:
                return self._keys

            metadata = await self.discovery.get_metadata()

            jwks_uri = metadata.get("jwks_uri")

            if not isinstance(jwks_uri, str):
                raise IDTokenValidationError(
                    "Missing JWKS endpoint"
                )

            parsed = urlparse(jwks_uri)

            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                raise IDTokenValidationError(
                    "Invalid JWKS endpoint"
                )

            try:
                async with httpx.AsyncClient(
                    timeout=10.0,
                    follow_redirects=False,
                    trust_env=False,
                ) as client:

                    response = await client.get(jwks_uri)

                    response.raise_for_status()

                    data = response.json()

            except (httpx.HTTPError, ValueError) as exc:
                raise IDTokenValidationError(
                    "Unable to retrieve provider signing keys"
                ) from exc

            if not isinstance(data, dict):
                raise IDTokenValidationError(
                    "Invalid JWKS response"
                )

            keys = data.get("keys")

            if not isinstance(keys, list) or not keys:
                raise IDTokenValidationError(
                    "JWKS response contains no valid keys"
                )

            validated_keys: list[dict[str, Any]] = []

            for key in keys:

                if not isinstance(key, dict):
                    raise IDTokenValidationError(
                        "Malformed JWKS key"
                    )

                if (
                    key.get("kty") != "RSA"
                    or not isinstance(key.get("kid"), str)
                    or not key["kid"]
                    or not isinstance(key.get("n"), str)
                    or not key["n"]
                    or not isinstance(key.get("e"), str)
                    or not key["e"]
                ):
                    continue

                if key.get("use", "sig") != "sig":
                    continue

                if key.get("alg", "RS256") != "RS256":
                    continue

                validated_keys.append(key)

            if not validated_keys:
                raise IDTokenValidationError(
                    "No supported signing keys available"
                )

            self._keys = validated_keys
            self._fetched_at = time.monotonic()

            return validated_keys


# ---------------------------------------------------------
# Signing Key Selection
# ---------------------------------------------------------

def _find_signing_key(
    keys: list[dict[str, Any]],
    kid: str,
) -> dict[str, Any] | None:
    """
    Find exactly one signing key matching the requested kid.

    Reject ambiguous key identifiers.
    """

    matching_keys = [
        key
        for key in keys
        if key.get("kid") == kid
    ]

    if len(matching_keys) > 1:
        raise IDTokenValidationError(
            "Ambiguous ID token signing key"
        )

    return matching_keys[0] if matching_keys else None


# ---------------------------------------------------------
# Shared Claim Validation
# ---------------------------------------------------------

def _required_string(
    claims: Mapping[str, Any],
    field: str,
) -> str:
    """Extract a required non-empty string claim."""

    value = claims.get(field)

    if not isinstance(value, str) or not value.strip():
        raise IDTokenValidationError(
            f"Invalid or missing ID token claim: {field}"
        )

    return value


def _validate_nonce(
    claims: Mapping[str, Any],
    expected_nonce: str,
) -> None:
    """Validate nonce against the stored login transaction."""

    token_nonce = claims.get("nonce")

    if (
        not isinstance(token_nonce, str)
        or not isinstance(expected_nonce, str)
        or not token_nonce
        or not expected_nonce
        or not hmac.compare_digest(
            token_nonce,
            expected_nonce,
        )
    ):
        raise IDTokenValidationError(
            "ID token nonce mismatch"
        )


def _validate_email_claims(
    claims: Mapping[str, Any],
) -> tuple[str | None, bool | None]:
    """Validate optional email identity claims."""

    email = claims.get("email")

    if email is not None and (
        not isinstance(email, str) 
        or not email.strip()
        ):
            raise IDTokenValidationError(
                "Invalid email claim"
            )

    email_verified = claims.get("email_verified")

    if email_verified is not None and not isinstance(
        email_verified, 
        bool,
    ):
            raise IDTokenValidationError(
                "Invalid email_verified claim"
            )

    return email, email_verified


def _validate_authorized_party(
    claims: Mapping[str, Any],
    client_id: str,
) -> None:
    """Validate the authorized party when present."""

    azp = claims.get("azp")

    if azp is not None and azp != client_id:
        raise IDTokenValidationError(
            "ID token authorized party mismatch"
        )

    audience = claims.get("aud")

    if (
        isinstance(audience, list) 
        and len(audience) > 1
        and azp != client_id
    ):
        raise IDTokenValidationError(
            "Multiple audiences require a valid azp"
        )


def _validate_temporal_claims(
    claims: Mapping[str, Any],
) -> None:
    """Validate JWT timestamp claim types."""

    for field in ("exp", "iat"):

        value = claims.get(field)

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
        ):
            raise IDTokenValidationError(
                f"Invalid ID token timestamp: {field}"
            )

    nbf = claims.get("nbf")

    if nbf is not None and (
        isinstance(nbf, bool)
        or not isinstance(nbf, int)
    ):
        raise IDTokenValidationError(
            "Invalid ID token timestamp: nbf"
        )


# ---------------------------------------------------------
# Issuer Validation
# ---------------------------------------------------------

def microsoft_expected_issuer(
    tenant_id: str,
) -> str:
    """
    Construct a trusted Microsoft tenant-specific issuer.

    Only UUID-based tenant identifiers are supported.
    """

    try:
        tenant = UUID(tenant_id)

    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(
            "MICROSOFT_TENANT_ID must be a valid UUID"
        ) from exc

    return (
        "https://login.microsoftonline.com/"
        f"{tenant}/v2.0"
    )


def _validate_expected_issuer(
    *,
    discovered_issuer: str,
    expected_issuer: str,
) -> None:
    """
    Validate the trusted issuer configuration.

    Microsoft multitenant issuer templates are not
    supported by this implementation.
    """

    if discovered_issuer != expected_issuer:
        raise IDTokenValidationError(
            "OIDC discovery issuer mismatch"
        )

    if "{tenantid}" in discovered_issuer.lower():
        raise IDTokenValidationError(
            "Microsoft multitenant issuer validation "
            "is not configured"
        )

    if "login.microsoftonline.com" in discovered_issuer:

        match = MICROSOFT_ISSUER_PATTERN.fullmatch(
            discovered_issuer
        )

        if match is None:
            raise IDTokenValidationError(
                "Microsoft requires a tenant-specific issuer"
            )


def _validate_microsoft_tenant(
    claims: Mapping[str, Any],
    expected_issuer: str,
) -> None:
    """
    Validate Microsoft tenant identity.

    The expected issuer must originate from trusted
    application configuration, not token claims.

    Only tenant-specific Microsoft issuers are supported.
    """

    microsoft_host = (
        "https://login.microsoftonline.com/"
    )

    if not expected_issuer.startswith(microsoft_host):
        return

    match = MICROSOFT_ISSUER_PATTERN.fullmatch(
        expected_issuer
    )

    if match is None:
        raise IDTokenValidationError(
            "Unsupported Microsoft issuer"
        )

    expected_tenant = match.group(1)

    token_tenant = claims.get("tid")

    if (
        not isinstance(token_tenant, str)
        or token_tenant.lower() != expected_tenant.lower()
    ):
        raise IDTokenValidationError(
            "Microsoft tenant mismatch"
        )


# ---------------------------------------------------------
# ID Token Verification
# ---------------------------------------------------------

async def verify_oidc_id_token(
    *,
    id_token: str,
    access_token: str,
    nonce: str,
    client_id: str,
    discovery: OIDCDiscoveryClient,
    key_cache: JWKSKeyCache,
    expected_issuer: str,
) -> SocialIdentityClaims:
    """
    Verify an OIDC ID token using trusted provider keys.

    Validation:
        - Trusted issuer configuration
        - RS256 signature
        - Audience
        - Expiration
        - Issued-at claim
        - Authorized party
        - Nonce
        - Subject
        - Optional email claims
        - Temporal claim types
        - Microsoft tenant

    Returns normalized identity claims only after
    successful verification.
    """

    if not isinstance(id_token, str) or not id_token:
        raise IDTokenValidationError(
            "Missing ID token"
        )

    if not isinstance(client_id, str) or not client_id:
        raise IDTokenValidationError(
            "Missing OIDC client ID"
        )

    if (
        not isinstance(access_token, str)
        or not access_token
    ):
        raise IDTokenValidationError(
            "Missing OIDC access token"
        )

    if (
        not isinstance(expected_issuer, str)
        or not expected_issuer
    ):
        raise IDTokenValidationError(
            "Missing expected OIDC issuer"
        )

    # -----------------------------------------------------
    # 1. Validate discovery issuer
    # -----------------------------------------------------

    metadata = await discovery.get_metadata()

    discovered_issuer = metadata.get("issuer")

    if not isinstance(discovered_issuer, str):
        raise IDTokenValidationError(
            "Invalid discovery issuer"
        )

    _validate_expected_issuer(
        discovered_issuer=discovered_issuer,
        expected_issuer=expected_issuer,
    )

    # -----------------------------------------------------
    # 2. Read unverified JWT header
    # -----------------------------------------------------

    try:
        header = jwt.get_unverified_header(
            id_token
        )

    except JWTError as exc:
        raise IDTokenValidationError(
            "Malformed ID token header"
        ) from exc

    if header.get("alg") not in ALLOWED_ALGORITHMS:
        raise IDTokenValidationError(
            "Unsupported ID token signing algorithm"
        )

    kid = header.get("kid")

    if not isinstance(kid, str) or not kid:
        raise IDTokenValidationError(
            "Missing ID token signing key identifier"
        )

    # -----------------------------------------------------
    # 3. Resolve signing key
    # -----------------------------------------------------

    keys = await key_cache.get_keys()

    matching_key = _find_signing_key(
        keys,
        kid,
    )

    if matching_key is None:

        keys = await key_cache.get_keys(
            force_refresh=True
        )

        matching_key = _find_signing_key(
            keys,
            kid,
        )

    if matching_key is None:
        raise IDTokenValidationError(
            "Unknown ID token signing key"
        )

    # -----------------------------------------------------
    # 4. Verify JWT
    # -----------------------------------------------------

    try:
        claims = jwt.decode(
            id_token,
            matching_key,
            algorithms=ALLOWED_ALGORITHMS,
            audience=client_id,
            issuer=expected_issuer,
            access_token=access_token,
            options={
                "verify_signature": True,
                "verify_aud": True,
                "verify_iss": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_nbf": True,
                "require_exp": True,
                "require_iat": True,
                "require_sub": True,
            },
        )

    except (JWTError, ValueError, TypeError) as exc:
        raise IDTokenValidationError(
            "ID token validation failed"
        ) from exc

    # -----------------------------------------------------
    # 5. Validate temporal claim types
    # -----------------------------------------------------

    _validate_temporal_claims(
        claims
    )

    # -----------------------------------------------------
    # 6. Validate authorized party
    # -----------------------------------------------------

    _validate_authorized_party(
        claims,
        client_id,
    )

    # -----------------------------------------------------
    # 7. Validate nonce
    # -----------------------------------------------------

    _validate_nonce(
        claims,
        nonce,
    )

    # -----------------------------------------------------
    # 8. Validate subject
    # -----------------------------------------------------

    subject = _required_string(
        claims,
        "sub",
    )

    # -----------------------------------------------------
    # 9. Validate optional email claims
    # -----------------------------------------------------

    email, email_verified = _validate_email_claims(
        claims
    )

    # -----------------------------------------------------
    # 10. Validate Microsoft tenant
    # -----------------------------------------------------

    _validate_microsoft_tenant(
        claims,
        expected_issuer,
    )

    # -----------------------------------------------------
    # 11. Return normalized identity
    # -----------------------------------------------------

    return SocialIdentityClaims(
        issuer=expected_issuer,
        subject=subject,
        email=email,
        email_verified=email_verified,
    )