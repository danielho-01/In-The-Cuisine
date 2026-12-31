# backend\app\services\social_auth\discovery.py

import asyncio
import copy
import json
import math
import re
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from .base import AuthenticationError


class OIDCDiscoveryError(AuthenticationError):
    """OIDC discovery failed or returned untrusted metadata."""


DEFAULT_CACHE_TTL = 3600
DEFAULT_HTTP_TIMEOUT = 10.0
MAX_METADATA_BYTES = 65536

REQUIRED_METADATA_FIELDS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
)

GOOGLE_DISCOVERY_URL = (
    "https://accounts.google.com/"
    ".well-known/openid-configuration"
)

GOOGLE_ISSUER = "https://accounts.google.com"

GOOGLE_ENDPOINTS = {
    "authorization_endpoint": (
        "https://accounts.google.com/o/oauth2/v2/auth"
    ),
    "token_endpoint": (
        "https://oauth2.googleapis.com/token"
    ),
    "jwks_uri": (
        "https://www.googleapis.com/oauth2/v3/certs"
    ),
}

GOOGLE_ENDPOINT_HOSTS = frozenset({
    "accounts.google.com",
    "oauth2.googleapis.com",
    "www.googleapis.com",
})

MICROSOFT_ENDPOINT_HOSTS = frozenset({
    "login.microsoftonline.com",
})

MICROSOFT_DISCOVERY_PATTERN = re.compile(
    r"^/([0-9a-fA-F-]{36})/v2\.0/"
    r"\.well-known/openid-configuration$"
)


def _validate_https_url(
    value: object,
    *,
    allowed_hosts: frozenset[str],
) -> str:
    """Return a trusted HTTPS URL or raise an error if it is invalid."""

    if not isinstance(value, str) or not value:
        raise OIDCDiscoveryError(
            "OIDC endpoint must be a non-empty URL"
        )

    if any(char.isspace() or ord(char) < 32 for char in value):
        raise OIDCDiscoveryError(
            "OIDC endpoint contains invalid characters"
        )

    if "\\" in value:
        raise OIDCDiscoveryError("Invalid OIDC endpoint URL")

    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise OIDCDiscoveryError(
            "Malformed OIDC endpoint URL"
        ) from exc

    if parsed.scheme != "https":
        raise OIDCDiscoveryError(
            "OIDC endpoints must use HTTPS"
        )

    if hostname not in allowed_hosts:
        raise OIDCDiscoveryError(
            "Untrusted OIDC endpoint host"
        )

    if port not in (None, 443):
        raise OIDCDiscoveryError(
            "Unexpected OIDC endpoint port"
        )

    if parsed.username is not None or parsed.password is not None:
        raise OIDCDiscoveryError(
            "OIDC endpoint credentials are not allowed"
        )

    if parsed.fragment:
        raise OIDCDiscoveryError(
            "OIDC endpoint fragments are not allowed"
        )

    if parsed.query:
        raise OIDCDiscoveryError(
            "OIDC endpoint query parameters are not allowed"
        )

    if not parsed.path.startswith("/"):
        raise OIDCDiscoveryError(
            "Invalid OIDC endpoint path"
        )

    return value


def _resolve_provider_configuration(
    discovery_url: str,
) -> tuple[str, frozenset[str]]:
    """
    Resolve the expected issuer and allowed hosts for a provider.

    Supports Google's fixed discovery URL and tenant-specific
    Microsoft Entra discovery URLs.
    """

    if not isinstance(discovery_url, str) or not discovery_url:
        raise OIDCDiscoveryError(
            "Discovery URL must be a non-empty string"
        )

    if discovery_url == GOOGLE_DISCOVERY_URL:
        return GOOGLE_ISSUER, GOOGLE_ENDPOINT_HOSTS

    _validate_https_url(
        discovery_url,
        allowed_hosts=MICROSOFT_ENDPOINT_HOSTS,
    )

    parsed = urlsplit(discovery_url)
    match = MICROSOFT_DISCOVERY_PATTERN.fullmatch(parsed.path)

    if match is None:
        raise OIDCDiscoveryError(
            "Unsupported Microsoft discovery URL"
        )

    tenant_id = match.group(1)

    try:
        tenant = UUID(tenant_id)
    except ValueError as exc:
        raise OIDCDiscoveryError(
            "Invalid Microsoft tenant identifier"
        ) from exc

    expected_issuer = (
        "https://login.microsoftonline.com/"
        f"{tenant}/v2.0"
    )

    return expected_issuer, MICROSOFT_ENDPOINT_HOSTS


def _validate_endpoint_path(
    field: str,
    value: str,
    *,
    expected_issuer: str,
) -> None:
    """Require an endpoint URL to match the trusted provider configuration."""

    if expected_issuer == GOOGLE_ISSUER:
        expected_url = GOOGLE_ENDPOINTS.get(field)

        if value != expected_url:
            raise OIDCDiscoveryError(
                f"Untrusted Google endpoint: {field}"
            )

        return

    microsoft_prefix = "https://login.microsoftonline.com/"
    microsoft_suffix = "/v2.0"

    if (
        not expected_issuer.startswith(microsoft_prefix)
        or not expected_issuer.endswith(microsoft_suffix)
    ):
        raise OIDCDiscoveryError(
            "Unsupported OIDC issuer configuration"
        )

    tenant = expected_issuer[
        len(microsoft_prefix):-len(microsoft_suffix)
    ]

    try:
        validated_tenant = UUID(tenant)
    except ValueError as exc:
        raise OIDCDiscoveryError(
            "Invalid Microsoft tenant identifier"
        ) from exc

    tenant = str(validated_tenant)

    expected_endpoints = {
        "authorization_endpoint": (
            "https://login.microsoftonline.com/"
            f"{tenant}/oauth2/v2.0/authorize"
        ),
        "token_endpoint": (
            "https://login.microsoftonline.com/"
            f"{tenant}/oauth2/v2.0/token"
        ),
        "jwks_uri": (
            "https://login.microsoftonline.com/"
            f"{tenant}/discovery/v2.0/keys"
        ),
    }

    expected_url = expected_endpoints.get(field)

    if value != expected_url:
        raise OIDCDiscoveryError(
            f"Untrusted Microsoft endpoint: {field}"
        )


def _validate_metadata(
    payload: object,
    *,
    expected_issuer: str,
    allowed_hosts: frozenset[str],
) -> dict[str, Any]:
    """Validate discovery metadata and return it as a dictionary."""

    if not isinstance(payload, Mapping):
        raise OIDCDiscoveryError(
            "OIDC metadata must be a JSON object"
        )

    metadata = dict(payload)

    for field in REQUIRED_METADATA_FIELDS:
        value = metadata.get(field)

        if not isinstance(value, str) or not value.strip():
            raise OIDCDiscoveryError(
                f"Missing or invalid OIDC metadata field: {field}"
            )

    if metadata["issuer"] != expected_issuer:
        raise OIDCDiscoveryError(
            "OIDC discovery issuer mismatch"
        )

    endpoint_fields = (
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
    )

    for field in endpoint_fields:
        value = metadata[field]

        _validate_https_url(
            value,
            allowed_hosts=allowed_hosts,
        )

        _validate_endpoint_path(
            field,
            value,
            expected_issuer=expected_issuer,
        )

    algorithms = metadata.get(
        "id_token_signing_alg_values_supported"
    )

    if (
        not isinstance(algorithms, list)
        or not all(isinstance(value, str) for value in algorithms)
        or "RS256" not in algorithms
    ):
        raise OIDCDiscoveryError(
            "Provider must advertise RS256"
        )

    pkce_methods = metadata.get(
        "code_challenge_methods_supported"
    )

    if pkce_methods is not None and (
        not isinstance(pkce_methods, list)
        or not all(
            isinstance(value, str)
            for value in pkce_methods
        )
        or "S256" not in pkce_methods
    ):
        raise OIDCDiscoveryError(
            "Provider does not advertise PKCE S256"
        )

    return metadata


class OIDCDiscoveryClient:
    """Retrieve, validate, and cache OIDC metadata."""

    def __init__(
        self,
        discovery_url: str,
        *,
        ttl_seconds: int = DEFAULT_CACHE_TTL,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
    ) -> None:
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or ttl_seconds <= 0
        ):
            raise ValueError(
                "Discovery cache TTL must be a positive integer"
            )

        if isinstance(timeout, bool):
            raise TypeError(
                "Discovery HTTP timeout must be a positive finite number"
            )

        try:
            timeout_value = float(timeout)
        except (TypeError, OverflowError, ValueError) as exc:
            raise ValueError(
                "Discovery HTTP timeout must be a positive finite number"
            ) from exc

        if not math.isfinite(timeout_value) or timeout_value <= 0:
            raise ValueError(
                "Discovery HTTP timeout must be a positive finite number"
            )

        (
            self.expected_issuer,
            self.allowed_hosts,
        ) = _resolve_provider_configuration(discovery_url)

        self.discovery_url = discovery_url
        self.ttl_seconds = ttl_seconds
        self.timeout = timeout_value

        self._metadata: dict[str, Any] | None = None
        self._fetched_at = 0.0

        self._lock = asyncio.Lock()
        self._cache_generation = 0

    def _cache_valid(self) -> bool:
        """Return whether cached metadata is still valid."""

        if self._metadata is None:
            return False

        return (
            time.monotonic() - self._fetched_at
        ) < self.ttl_seconds

    async def get_metadata(
        self,
        *,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Return validated metadata, fetching it when needed."""

        if not force_refresh and self._cache_valid():
            return copy.deepcopy(self._metadata)

        async with self._lock:
            if not force_refresh and self._cache_valid():
                return copy.deepcopy(self._metadata)

            generation = self._cache_generation
            metadata = await self._fetch_metadata()

            if generation != self._cache_generation:
                raise OIDCDiscoveryError(
                    "OIDC discovery cache was invalidated during retrieval"
                )

            self._metadata = metadata
            self._fetched_at = time.monotonic()

            return copy.deepcopy(metadata)

    async def _fetch_metadata(self) -> dict[str, Any]:
        """Fetch and validate trusted provider metadata."""

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                async with client.stream(
                    "GET",
                    self.discovery_url,
                ) as response:
                    response.raise_for_status()

                    body = bytearray()

                    async for chunk in response.aiter_bytes(
                        chunk_size=8192
                    ):
                        if len(body) + len(chunk) > MAX_METADATA_BYTES:
                            raise OIDCDiscoveryError(
                                "OIDC metadata response is too large"
                            )

                        body.extend(chunk)

                payload = json.loads(body)

        except httpx.HTTPError as exc:
            raise OIDCDiscoveryError(
                "OIDC discovery request failed"
            ) from exc
        except (ValueError, UnicodeDecodeError) as exc:
            raise OIDCDiscoveryError(
                "OIDC discovery returned invalid JSON"
            ) from exc

        return _validate_metadata(
            payload,
            expected_issuer=self.expected_issuer,
            allowed_hosts=self.allowed_hosts,
        )

    def invalidate_cache(self) -> None:
        """Invalidate cached metadata and pending cache writes."""

        self._cache_generation += 1
        self._metadata = None
        self._fetched_at = 0.0
