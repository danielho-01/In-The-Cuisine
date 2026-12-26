# backend/tests/test_oidc_verifier.py
import time

import pytest
from jose import JWTError

from app.services.social_auth import verifier
from app.services.social_auth.base import IDTokenValidationError


CLIENT_ID = "test-client-id"
NONCE = "test-nonce"
ISSUER = "https://accounts.google.com"
KID = "test-key-id"


class FakeDiscovery:
    def __init__(self, issuer=ISSUER):
        self.issuer = issuer
        self.calls = 0

    async def get_metadata(self):
        self.calls += 1
        return {"issuer": self.issuer}


class FakeKeyCache:
    def __init__(self, keys=None, refreshed_keys=None):
        self.keys = (
            [{"kid": KID, "kty": "RSA"}]
            if keys is None
            else keys
        )
        self.refreshed_keys = (
            self.keys if refreshed_keys is None else refreshed_keys
        )
        self.calls = []

    async def get_keys(self, *, force_refresh=False):
        self.calls.append(force_refresh)
        return self.refreshed_keys if force_refresh else self.keys


def _valid_claims(**overrides):
    claims = {
        "iss": ISSUER,
        "sub": "user-123",
        "aud": CLIENT_ID,
        "exp": int(time.time()) + 3600,
        "iat": int(time.time()),
        "nonce": NONCE,
        "email": "user@example.com",
        "email_verified": True,
    }
    claims.update(overrides)
    return claims


def _mock_jwt_success(monkeypatch, claims=None, *, kid=KID):
    if claims is None:
        claims = _valid_claims()

    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        lambda token: {"alg": "RS256", "kid": kid},
    )
    monkeypatch.setattr(
        verifier.jwt,
        "decode",
        lambda *args, **kwargs: claims,
    )


@pytest.mark.asyncio
async def test_valid_token_returns_normalized_identity(monkeypatch):
    _mock_jwt_success(monkeypatch)
    discovery = FakeDiscovery()
    key_cache = FakeKeyCache()

    identity = await verifier.verify_oidc_id_token(
        id_token="header.payload.signature",
        nonce=NONCE,
        client_id=CLIENT_ID,
        discovery=discovery,
        key_cache=key_cache,
        expected_issuer=ISSUER,
    )

    assert identity.issuer == ISSUER
    assert identity.subject == "user-123"
    assert identity.email == "user@example.com"
    assert identity.email_verified is True
    assert discovery.calls == 1
    assert key_cache.calls == [False]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id_token", ""),
        ("client_id", ""),
        ("expected_issuer", ""),
    ],
)
@pytest.mark.asyncio
async def test_missing_required_input_is_rejected(field, value):
    kwargs = {
        "id_token": "header.payload.signature",
        "nonce": NONCE,
        "client_id": CLIENT_ID,
        "discovery": FakeDiscovery(),
        "key_cache": FakeKeyCache(),
        "expected_issuer": ISSUER,
    }
    kwargs[field] = value

    with pytest.raises(IDTokenValidationError):
        await verifier.verify_oidc_id_token(**kwargs)


@pytest.mark.asyncio
async def test_discovered_issuer_mismatch_is_rejected(monkeypatch):
    _mock_jwt_success(monkeypatch)

    with pytest.raises(IDTokenValidationError, match="issuer mismatch"):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(issuer="https://example.com"),
            key_cache=FakeKeyCache(),
            expected_issuer=ISSUER,
        )


@pytest.mark.parametrize("algorithm", ["none", "HS256", ""])
@pytest.mark.asyncio
async def test_unsupported_jwt_algorithm_is_rejected(
    monkeypatch,
    algorithm,
):
    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        lambda token: {"alg": algorithm, "kid": KID},
    )

    with pytest.raises(
        IDTokenValidationError,
        match="Unsupported ID token signing algorithm",
    ):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=FakeKeyCache(),
            expected_issuer=ISSUER,
        )


@pytest.mark.parametrize(
    "header",
    [
        {},
        {"alg": "RS256"},
        {"kid": ""},
    ],
)
@pytest.mark.asyncio
async def test_missing_or_malformed_header_is_rejected(
    monkeypatch,
    header,
):
    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        lambda token: header,
    )

    expected_message = (
        "Unsupported ID token signing algorithm"
        if header.get("alg") != "RS256"
        else "Missing ID token signing key identifier"
    )

    with pytest.raises(IDTokenValidationError, match=expected_message):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=FakeKeyCache(),
            expected_issuer=ISSUER,
        )


@pytest.mark.asyncio
async def test_malformed_jwt_header_is_rejected(monkeypatch):
    def raise_jwt_error(token):
        raise JWTError("bad header")

    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        raise_jwt_error,
    )

    with pytest.raises(
        IDTokenValidationError,
        match="Malformed ID token header",
    ):
        await verifier.verify_oidc_id_token(
            id_token="not-a-jwt",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=FakeKeyCache(),
            expected_issuer=ISSUER,
        )


@pytest.mark.asyncio
async def test_unknown_key_triggers_refresh(monkeypatch):
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[{"kid": "old-key", "kty": "RSA"}],
        refreshed_keys=[{"kid": KID, "kty": "RSA"}],
    )

    await verifier.verify_oidc_id_token(
        id_token="header.payload.signature",
        nonce=NONCE,
        client_id=CLIENT_ID,
        discovery=FakeDiscovery(),
        key_cache=key_cache,
        expected_issuer=ISSUER,
    )

    assert key_cache.calls == [False, True]


@pytest.mark.asyncio
async def test_unknown_key_after_refresh_is_rejected(monkeypatch):
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[{"kid": "old-key", "kty": "RSA"}],
        refreshed_keys=[{"kid": "still-not-the-key", "kty": "RSA"}],
    )

    with pytest.raises(
        IDTokenValidationError,
        match="Unknown ID token signing key",
    ):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=key_cache,
            expected_issuer=ISSUER,
        )

    assert key_cache.calls == [False, True]


@pytest.mark.asyncio
async def test_ambiguous_matching_keys_are_rejected(monkeypatch):
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[
            {"kid": KID, "kty": "RSA"},
            {"kid": KID, "kty": "RSA"},
        ],
    )

    with pytest.raises(IDTokenValidationError, match="Ambiguous"):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=key_cache,
            expected_issuer=ISSUER,
        )


@pytest.mark.asyncio
async def test_ambiguous_keys_after_refresh_are_rejected(monkeypatch):
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[{"kid": "old-key", "kty": "RSA"}],
        refreshed_keys=[
            {"kid": KID, "kty": "RSA"},
            {"kid": KID, "kty": "RSA"},
        ],
    )

    with pytest.raises(IDTokenValidationError, match="Ambiguous"):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=key_cache,
            expected_issuer=ISSUER,
        )

    assert key_cache.calls == [False, True]


@pytest.mark.asyncio
async def test_jwt_decode_error_is_wrapped(monkeypatch):
    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        lambda token: {"alg": "RS256", "kid": KID},
    )

    def raise_jwt_error(*args, **kwargs):
        raise JWTError("invalid signature")

    monkeypatch.setattr(verifier.jwt, "decode", raise_jwt_error)

    with pytest.raises(
        IDTokenValidationError,
        match="ID token validation failed",
    ):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=FakeKeyCache(),
            expected_issuer=ISSUER,
        )


@pytest.mark.parametrize(
    ("claim", "value", "message"),
    [
        ("nonce", "wrong-nonce", "nonce mismatch"),
        ("nonce", "", "nonce mismatch"),
        ("nonce", 123, "nonce mismatch"),
        ("nonce", None, "nonce mismatch"),
        ("sub", "", "claim: sub"),
        ("exp", True, "timestamp: exp"),
        ("nbf", False, "timestamp: nbf"),
        ("iat", "123", "timestamp: iat"),
        ("email", 123, "Invalid email claim"),
        ("email_verified", "true", "Invalid email_verified claim"),
        ("azp", "wrong-client", "authorized party mismatch"),
        ("aud", [CLIENT_ID, "another-client"], "Multiple audiences"),
    ],
)
@pytest.mark.asyncio
async def test_invalid_claims_are_rejected(
    monkeypatch,
    claim,
    value,
    message,
):
    claims = _valid_claims(**{claim: value})
    _mock_jwt_success(monkeypatch, claims=claims)

    with pytest.raises(IDTokenValidationError, match=message):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=FakeKeyCache(),
            expected_issuer=ISSUER,
        )


@pytest.mark.parametrize(
    ("claim", "message"),
    [
        ("exp", "timestamp: exp"),
        ("iat", "timestamp: iat"),
        ("sub", "claim: sub"),
    ],
)
@pytest.mark.asyncio
async def test_missing_required_claims_are_rejected(
    monkeypatch,
    claim,
    message,
):
    claims = _valid_claims()
    claims.pop(claim)

    _mock_jwt_success(monkeypatch, claims=claims)

    with pytest.raises(IDTokenValidationError, match=message):
        await verifier.verify_oidc_id_token(
            id_token="header.payload.signature",
            nonce=NONCE,
            client_id=CLIENT_ID,
            discovery=FakeDiscovery(),
            key_cache=FakeKeyCache(),
            expected_issuer=ISSUER,
        )


@pytest.mark.asyncio
async def test_optional_email_claims_may_be_omitted(monkeypatch):
    claims = _valid_claims()
    claims.pop("email")
    claims.pop("email_verified")
    _mock_jwt_success(monkeypatch, claims=claims)

    identity = await verifier.verify_oidc_id_token(
        id_token="header.payload.signature",
        nonce=NONCE,
        client_id=CLIENT_ID,
        discovery=FakeDiscovery(),
        key_cache=FakeKeyCache(),
        expected_issuer=ISSUER,
    )

    assert identity.email is None
    assert identity.email_verified is None


def test_microsoft_expected_issuer_normalizes_uuid():
    tenant_id = "12345678-1234-5678-9ABC-123456789ABC"

    assert verifier.microsoft_expected_issuer(tenant_id) == (
        "https://login.microsoftonline.com/"
        "12345678-1234-5678-9abc-123456789abc/v2.0"
    )


@pytest.mark.parametrize("tenant_id", ["not-a-uuid", "", None])
def test_microsoft_expected_issuer_rejects_invalid_tenant(tenant_id):
    with pytest.raises(ValueError, match="valid UUID"):
        verifier.microsoft_expected_issuer(tenant_id)


def test_microsoft_tenant_mismatch_is_rejected():
    expected_issuer = verifier.microsoft_expected_issuer(
        "12345678-1234-5678-9abc-123456789abc"
    )
    claims = {"tid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}

    with pytest.raises(IDTokenValidationError, match="tenant mismatch"):
        verifier._validate_microsoft_tenant(claims, expected_issuer)


def test_microsoft_tenant_match_is_accepted():
    tenant_id = "12345678-1234-5678-9abc-123456789abc"
    expected_issuer = verifier.microsoft_expected_issuer(tenant_id)

    verifier._validate_microsoft_tenant(
        {"tid": tenant_id.upper()},
        expected_issuer,
    )
