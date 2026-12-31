# backend\tests\test_oidc_discovery_client.py
import asyncio
import copy

import httpx
import pytest

from app.services.social_auth import discovery


def _google_metadata():
    return {
        "issuer": discovery.GOOGLE_ISSUER,
        "authorization_endpoint": (
            discovery.GOOGLE_ENDPOINTS["authorization_endpoint"]
        ),
        "token_endpoint": discovery.GOOGLE_ENDPOINTS["token_endpoint"],
        "jwks_uri": discovery.GOOGLE_ENDPOINTS["jwks_uri"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    }


def _validate_google_metadata(payload):
    return discovery._validate_metadata(
        payload,
        expected_issuer=discovery.GOOGLE_ISSUER,
        allowed_hosts=discovery.GOOGLE_ENDPOINT_HOSTS,
    )


def _install_transport(monkeypatch, handler):
    """Route the discovery client's HTTP requests through a mock transport."""
    real_async_client = httpx.AsyncClient

    def mock_async_client(**kwargs):
        return real_async_client(
            transport=httpx.MockTransport(handler),
            **kwargs,
        )

    monkeypatch.setattr(discovery.httpx, "AsyncClient", mock_async_client)


def test_valid_google_metadata_is_accepted():
    payload = _google_metadata()

    result = _validate_google_metadata(payload)

    assert result == payload


@pytest.mark.parametrize(
    "field",
    discovery.REQUIRED_METADATA_FIELDS,
)
def test_missing_required_metadata_field_is_rejected(field):
    payload = _google_metadata()
    del payload[field]

    with pytest.raises(discovery.OIDCDiscoveryError):
        _validate_google_metadata(payload)


def test_issuer_mismatch_is_rejected():
    payload = _google_metadata()
    payload["issuer"] = "https://example.com"

    with pytest.raises(discovery.OIDCDiscoveryError):
        _validate_google_metadata(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("authorization_endpoint", "https://accounts.google.com/other"),
        ("token_endpoint", "https://oauth2.googleapis.com/other"),
        ("jwks_uri", "https://www.googleapis.com/other"),
    ],
)
def test_unexpected_google_endpoint_is_rejected(field, value):
    payload = _google_metadata()
    payload[field] = value

    with pytest.raises(discovery.OIDCDiscoveryError):
        _validate_google_metadata(payload)


@pytest.mark.parametrize(
    "algorithms",
    [
        None,
        "RS256",
        [],
        ["HS256"],
        ["RS256", 123],
    ],
)
def test_missing_or_invalid_rs256_metadata_is_rejected(algorithms):
    payload = _google_metadata()

    if algorithms is None:
        payload.pop("id_token_signing_alg_values_supported")
    else:
        payload["id_token_signing_alg_values_supported"] = algorithms

    with pytest.raises(discovery.OIDCDiscoveryError):
        _validate_google_metadata(payload)


@pytest.mark.parametrize(
    "pkce_methods",
    [
        "S256",
        [],
        ["plain"],
        ["S256", 123],
    ],
)
def test_invalid_pkce_metadata_is_rejected(pkce_methods):
    payload = _google_metadata()
    payload["code_challenge_methods_supported"] = pkce_methods

    with pytest.raises(discovery.OIDCDiscoveryError):
        _validate_google_metadata(payload)


def test_pkce_metadata_may_be_omitted():
    payload = _google_metadata()
    payload.pop("code_challenge_methods_supported")

    assert _validate_google_metadata(payload) == payload


@pytest.mark.asyncio
async def test_client_fetches_and_returns_validated_metadata(monkeypatch):
    payload = _google_metadata()

    async def handler(request):
        assert str(request.url) == discovery.GOOGLE_DISCOVERY_URL
        return httpx.Response(200, json=payload)

    _install_transport(monkeypatch, handler)
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)

    result = await client.get_metadata()

    assert result == payload


@pytest.mark.asyncio
async def test_http_error_is_reported_as_discovery_error(monkeypatch):
    async def handler(request):
        return httpx.Response(503, request=request)

    _install_transport(monkeypatch, handler)
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)

    with pytest.raises(
        discovery.OIDCDiscoveryError,
        match="request failed",
    ):
        await client.get_metadata()


@pytest.mark.asyncio
async def test_invalid_json_is_reported_as_discovery_error(monkeypatch):
    async def handler(request):
        return httpx.Response(
            200,
            content=b"{not valid JSON",
            headers={"content-type": "application/json"},
        )

    _install_transport(monkeypatch, handler)
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)

    with pytest.raises(
        discovery.OIDCDiscoveryError,
        match="invalid JSON",
    ):
        await client.get_metadata()


@pytest.mark.asyncio
async def test_oversized_response_is_rejected(monkeypatch):
    async def handler(request):
        return httpx.Response(
            200,
            content=b"x" * (discovery.MAX_METADATA_BYTES + 1),
        )

    _install_transport(monkeypatch, handler)
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)

    with pytest.raises(
        discovery.OIDCDiscoveryError,
        match="too large",
    ):
        await client.get_metadata()


@pytest.mark.asyncio
async def test_cached_metadata_is_returned_as_a_copy(monkeypatch):
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)
    payload = _google_metadata()
    calls = 0

    async def fake_fetch_metadata():
        nonlocal calls
        calls += 1
        return copy.deepcopy(payload)

    monkeypatch.setattr(client, "_fetch_metadata", fake_fetch_metadata)

    first_result = await client.get_metadata()
    first_result["issuer"] = "modified"

    second_result = await client.get_metadata()

    assert calls == 1
    assert second_result["issuer"] == discovery.GOOGLE_ISSUER


@pytest.mark.asyncio
async def test_expired_cache_is_refetched(monkeypatch):
    client = discovery.OIDCDiscoveryClient(
        discovery.GOOGLE_DISCOVERY_URL,
        ttl_seconds=5,
    )
    payload = _google_metadata()
    calls = 0
    clock = [100.0]

    monkeypatch.setattr(discovery.time, "monotonic", lambda: clock[0])

    async def fake_fetch_metadata():
        nonlocal calls
        calls += 1
        return copy.deepcopy(payload)

    monkeypatch.setattr(client, "_fetch_metadata", fake_fetch_metadata)

    await client.get_metadata()
    clock[0] += 6
    await client.get_metadata()

    assert calls == 2


@pytest.mark.asyncio
async def test_concurrent_requests_share_one_fetch(monkeypatch):
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)
    payload = _google_metadata()
    calls = 0

    async def fake_fetch_metadata():
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.02)
        return copy.deepcopy(payload)

    monkeypatch.setattr(client, "_fetch_metadata", fake_fetch_metadata)

    results = await asyncio.gather(
        *(client.get_metadata() for _ in range(10))
    )

    assert calls == 1
    assert all(result == payload for result in results)


@pytest.mark.asyncio
async def test_invalidate_cache_forces_refetch(monkeypatch):
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)
    payload = _google_metadata()
    calls = 0

    async def fake_fetch_metadata():
        nonlocal calls
        calls += 1
        return copy.deepcopy(payload)

    monkeypatch.setattr(client, "_fetch_metadata", fake_fetch_metadata)

    await client.get_metadata()
    client.invalidate_cache()
    await client.get_metadata()

    assert calls == 2


@pytest.mark.asyncio
async def test_invalidation_during_fetch_prevents_cache_write(monkeypatch):
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)
    payload = _google_metadata()
    fetch_started = asyncio.Event()
    allow_fetch_to_finish = asyncio.Event()

    async def fake_fetch_metadata():
        fetch_started.set()
        await allow_fetch_to_finish.wait()
        return copy.deepcopy(payload)

    monkeypatch.setattr(client, "_fetch_metadata", fake_fetch_metadata)

    task = asyncio.create_task(client.get_metadata())
    await fetch_started.wait()
    client.invalidate_cache()
    allow_fetch_to_finish.set()

    with pytest.raises(
        discovery.OIDCDiscoveryError,
        match="invalidated during retrieval",
    ):
        await task

    assert client._metadata is None


def _microsoft_discovery_url(tenant_id):
    return (
        f"https://login.microsoftonline.com/{tenant_id}"
        "/v2.0/.well-known/openid-configuration"
    )


def _microsoft_metadata(tenant_id):
    issuer = (
        f"https://login.microsoftonline.com/{tenant_id}/v2.0"
    )
    return {
        "issuer": issuer,
        "authorization_endpoint": (
            f"https://login.microsoftonline.com/{tenant_id}"
            "/oauth2/v2.0/authorize"
        ),
        "token_endpoint": (
            f"https://login.microsoftonline.com/{tenant_id}"
            "/oauth2/v2.0/token"
        ),
        "jwks_uri": (
            f"https://login.microsoftonline.com/{tenant_id}"
            "/discovery/v2.0/keys"
        ),
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    }


def test_valid_microsoft_metadata_is_accepted():
    tenant_id = "12345678-1234-5678-9abc-123456789abc"
    payload = _microsoft_metadata(tenant_id)
    issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"

    result = discovery._validate_metadata(
        payload,
        expected_issuer=issuer,
        allowed_hosts=discovery.MICROSOFT_ENDPOINT_HOSTS,
    )

    assert result == payload


@pytest.mark.asyncio
async def test_force_refresh_fetches_fresh_metadata(monkeypatch):
    client = discovery.OIDCDiscoveryClient(discovery.GOOGLE_DISCOVERY_URL)
    payload = _google_metadata()
    calls = 0

    async def fake_fetch_metadata():
        nonlocal calls
        calls += 1
        return copy.deepcopy(payload)

    monkeypatch.setattr(client, "_fetch_metadata", fake_fetch_metadata)

    await client.get_metadata()
    await client.get_metadata(force_refresh=True)

    assert calls == 2


@pytest.mark.parametrize(
    "ttl_seconds",
    [0, -1, True, 1.5],
)
def test_invalid_cache_ttl_is_rejected(ttl_seconds):
    with pytest.raises(ValueError, match="TTL"):
        discovery.OIDCDiscoveryClient(
            discovery.GOOGLE_DISCOVERY_URL,
            ttl_seconds=ttl_seconds,
        )


@pytest.mark.parametrize(
    ("timeout", "expected_error"),
    [
        (0, ValueError),
        (-1, ValueError),
        (True, TypeError),
        (float("nan"), ValueError),
        (float("inf"), ValueError),
        (-float("inf"), ValueError),
    ],
)
def test_invalid_http_timeout_is_rejected(timeout, expected_error):
    with pytest.raises(expected_error, match="timeout"):
        discovery.OIDCDiscoveryClient(
            discovery.GOOGLE_DISCOVERY_URL,
            timeout=timeout,
        )

@pytest.mark.asyncio
async def test_client_fetches_valid_microsoft_metadata(monkeypatch):
    tenant_id = "12345678-1234-5678-9abc-123456789abc"
    payload = _microsoft_metadata(tenant_id)

    async def handler(request):
        assert str(request.url) == _microsoft_discovery_url(tenant_id)
        return httpx.Response(200, json=payload)

    _install_transport(monkeypatch, handler)

    client = discovery.OIDCDiscoveryClient(
        _microsoft_discovery_url(tenant_id)
    )

    result = await client.get_metadata()

    assert result == payload
