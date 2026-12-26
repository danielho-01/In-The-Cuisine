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


# ---------------------------------------------------------
# Exceptions
# ---------------------------------------------------------

class OIDCDiscoveryError(AuthenticationError):
    """OIDC discovery failed or returned untrusted metadata."""


# ---------------------------------------------------------
# Constants
# ---------------------------------------------------------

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


# ---------------------------------------------------------
# URL Validation
# ---------------------------------------------------------

def _validate_https_url(
    value: object,
    *,
    allowed_hosts: frozenset[str],
) -> str:
    """Validate an HTTPS URL whose host is explicitly trusted."""

    if not isinstance(value, str) or not value:
        raise OIDCDiscoveryError(
            "OIDC endpoint must be a non-empty URL"
        )

    if any(
        char.isspace() or ord(char) < 32
        for char in value
    ):
        raise OIDCDiscoveryError(
            "OIDC endpoint contains invalid characters"
        )

    if "\\" in value:
        raise OIDCDiscoveryError(
            "Invalid OIDC endpoint URL"
        )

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

    if (
        parsed.username is not None
        or parsed.password is not None
    ):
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


# ---------------------------------------------------------
# Provider Configuration
# ---------------------------------------------------------

def _resolve_provider_configuration(
    discovery_url: str,
) -> tuple[str, frozenset[str]]:
    """
    Resolve trusted provider configuration.

    Only Google and tenant-specific Microsoft Entra
    discovery URLs are supported.
    """

    if not isinstance(discovery_url, str) or not discovery_url:
        raise OIDCDiscoveryError(
            "Discovery URL must be a non-empty string"
        )

    # -----------------------------------------------------
    # Google
    # -----------------------------------------------------

    if discovery_url == GOOGLE_DISCOVERY_URL:
        return (
            GOOGLE_ISSUER,
            GOOGLE_ENDPOINT_HOSTS,
        )

    # -----------------------------------------------------
    # Microsoft
    # -----------------------------------------------------

    _validate_https_url(
        discovery_url,
        allowed_hosts=MICROSOFT_ENDPOINT_HOSTS,
    )

    parsed = urlsplit(discovery_url)

    match = MICROSOFT_DISCOVERY_PATTERN.fullmatch(
        parsed.path
    )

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

    return (
        expected_issuer,
        MICROSOFT_ENDPOINT_HOSTS,
    )


# ---------------------------------------------------------
# Endpoint Validation
# ---------------------------------------------------------

def _validate_endpoint_path(
    field: str,
    value: str,
    *,
    expected_issuer: str,
) -> None:
    """
    Validate complete OIDC endpoint URLs.

    Google:
        Require exact trusted endpoints.

    Microsoft:
        Require exact tenant-specific endpoints.
    """

    # -----------------------------------------------------
    # Google
    # -----------------------------------------------------

    if expected_issuer == GOOGLE_ISSUER