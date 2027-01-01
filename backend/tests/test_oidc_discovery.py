# backend\tests\test_oidc_discovery.py
import pytest

from app.services.social_auth.discovery import (
    GOOGLE_DISCOVERY_URL,
    GOOGLE_ENDPOINT_HOSTS,
    GOOGLE_ISSUER,
    MICROSOFT_ENDPOINT_HOSTS,
    OIDCDiscoveryError,
    _resolve_provider_configuration,
    _validate_https_url,
)


def test_google_discovery_url_resolves_to_trusted_configuration():
    issuer, allowed_hosts = _resolve_provider_configuration(GOOGLE_DISCOVERY_URL)

    assert issuer == GOOGLE_ISSUER
    assert allowed_hosts == GOOGLE_ENDPOINT_HOSTS


def test_valid_microsoft_discovery_url_resolves_tenant_issuer():
    tenant_id = "12345678-1234-5678-9abc-123456789abc"
    discovery_url = (
        f"https://login.microsoftonline.com/{tenant_id}"
        "/v2.0/.well-known/openid-configuration"
    )

    issuer, allowed_hosts = _resolve_provider_configuration(discovery_url)

    assert issuer == (f"https://login.microsoftonline.com/{tenant_id}/v2.0")
    assert allowed_hosts == MICROSOFT_ENDPOINT_HOSTS


@pytest.mark.parametrize(
    "discovery_url",
    [
        "",
        (
            "http://login.microsoftonline.com/"
            "12345678-1234-5678-9abc-123456789abc"
            "/v2.0/.well-known/openid-configuration"
        ),
        (
            "https://example.com/"
            "12345678-1234-5678-9abc-123456789abc"
            "/v2.0/.well-known/openid-configuration"
        ),
        (
            "https://login.microsoftonline.com/not-a-tenant"
            "/v2.0/.well-known/openid-configuration"
        ),
        (
            "https://login.microsoftonline.com/"
            "12345678-1234-5678-9abc-123456789abc"
            "/v2.0/.well-known/openid-configuration?x=1"
        ),
    ],
)
def test_untrusted_or_malformed_discovery_urls_are_rejected(discovery_url):
    with pytest.raises(OIDCDiscoveryError):
        _resolve_provider_configuration(discovery_url)


@pytest.mark.parametrize(
    "url",
    [
        "https://accounts.google.com/o/oauth2/v2/auth",
        "https://oauth2.googleapis.com/token",
        "https://www.googleapis.com/oauth2/v3/certs",
    ],
)
def test_valid_google_endpoint_urls_are_accepted(url):
    assert (
        _validate_https_url(
            url,
            allowed_hosts=GOOGLE_ENDPOINT_HOSTS,
        )
        == url
    )


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://accounts.google.com/path",
        "https://example.com/path",
        "https://accounts.google.com:444/path",
        "https://user:pass@accounts.google.com/path",
        "https://accounts.google.com/path?x=1",
        "https://accounts.google.com/path#fragment",
        "https://accounts.google.com\\@example.com/path",
        "https://accounts.google.com/a path",
    ],
)
def test_invalid_endpoint_urls_are_rejected(url):
    with pytest.raises(OIDCDiscoveryError):
        _validate_https_url(
            url,
            allowed_hosts=GOOGLE_ENDPOINT_HOSTS,
        )


def test_endpoint_url_with_explicit_https_port_is_accepted():
    url = "https://accounts.google.com:443/path"

    assert (
        _validate_https_url(
            url,
            allowed_hosts=GOOGLE_ENDPOINT_HOSTS,
        )
        == url
    )
