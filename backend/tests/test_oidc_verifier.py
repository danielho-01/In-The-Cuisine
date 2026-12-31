# backend/tests/test_oidc_verifier.py
"""Unit tests for OIDC ID-token verification in In The Cuisine.

Covers trusted issuer discovery, JWT header and algorithm validation, JWKS
selection and rotation, required and optional claims, nonce and audience
checks, and Microsoft tenant restrictions. JWT decoding is mocked here;
cryptographic signature checks belong to test_oidc_verifier_crypto.py.
"""

import time

import pytest
from jose import JWTError

from app.services.social_auth import verifier
from app.services.social_auth.base import IDTokenValidationError

CLIENT_ID = "test-client-id"
NONCE = "test-nonce"
ACCESS_TOKEN = "test-access-token"
ISSUER = "https://accounts.google.com"
KID = "test-key-id"
ID_TOKEN = "header.payload.signature"


class FakeDiscovery:
    """Simulate OIDC discovery without network calls.

    Args:
        issuer: Issuer returned in discovery metadata.

    Attributes:
        calls: Number of metadata requests made.
    """

    def __init__(self, issuer=ISSUER):
        self.issuer = issuer
        self.calls = 0

    async def get_metadata(self):
        """Return configured issuer metadata and record the call."""
        self.calls += 1
        return {"issuer": self.issuer}


class FakeKeyCache:
    """Simulate JWKS retrieval, including a forced refresh.

    Args:
        keys: Keys available on the initial request.
        refreshed_keys: Keys available after a forced refresh.

    Attributes:
        calls: Boolean force-refresh flags for each request.
    """

    def __init__(self, keys=None, refreshed_keys=None):
        self.keys = [{"kid": KID, "kty": "RSA"}] if keys is None else keys
        self.refreshed_keys = self.keys if refreshed_keys is None else refreshed_keys
        self.calls = []

    async def get_keys(self, *, force_refresh=False):
        """Return initial or refreshed keys and record the request."""
        self.calls.append(force_refresh)
        return self.refreshed_keys if force_refresh else self.keys


def _valid_claims(**overrides):
    """Construct baseline claims for unit tests.

    Args:
        **overrides: Claims to replace or add.

    Returns:
        A claims dictionary with an expiration one hour in the future.
    """
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "user-123",
        "aud": CLIENT_ID,
        "exp": now + 3600,
        "iat": now,
        "nonce": NONCE,
        "email": "user@example.com",
        "email_verified": True,
    }
    claims.update(overrides)
    return claims


def _mock_jwt_success(monkeypatch, claims=None, *, kid=KID):
    """Mock JWT header parsing and decoding for claim-validation tests.

    Args:
        monkeypatch: Pytest monkeypatch fixture.
        claims: Decoded claims to return, or valid defaults.
        kid: Key identifier returned in the JWT header.

    Notes:
        This bypasses cryptographic verification intentionally.
    """
    if claims is None:
        claims = _valid_claims()
    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        lambda token: {"alg": "RS256", "kid": kid},
    )
    monkeypatch.setattr(verifier.jwt, "decode", lambda *args, **kwargs: claims)


async def _verify_token(
    *,
    id_token=ID_TOKEN,
    access_token=ACCESS_TOKEN,
    nonce=NONCE,
    client_id=CLIENT_ID,
    discovery=None,
    key_cache=None,
    expected_issuer=ISSUER,
):
    """Call the production verifier with overridable test defaults.

    Args:
        id_token: Encoded OIDC ID token.
        access_token: Associated OAuth access token.
        nonce: Nonce stored for the authorization transaction.
        client_id: Trusted OAuth client identifier.
        discovery: Fake or real discovery client.
        key_cache: Fake or real JWKS cache.
        expected_issuer: Issuer trusted by the application.

    Returns:
        Normalized SocialIdentityClaims on successful verification.

    Raises:
        IDTokenValidationError: If verification fails.
    """
    if discovery is None:
        discovery = FakeDiscovery()
    if key_cache is None:
        key_cache = FakeKeyCache()
    return await verifier.verify_oidc_id_token(
        id_token=id_token,
        access_token=access_token,
        nonce=nonce,
        client_id=client_id,
        discovery=discovery,
        key_cache=key_cache,
        expected_issuer=expected_issuer,
    )


@pytest.mark.asyncio
async def test_valid_token_returns_normalized_identity(monkeypatch):
    """Accept valid claims and return the normalized social identity.

    Expected:
        One discovery request and one cached-key lookup, without refresh.
    """
    _mock_jwt_success(monkeypatch)
    discovery = FakeDiscovery()
    key_cache = FakeKeyCache()
    identity = await _verify_token(discovery=discovery, key_cache=key_cache)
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
        ("access_token", ""),
        ("client_id", ""),
        ("expected_issuer", ""),
    ],
)
@pytest.mark.asyncio
async def test_missing_required_input_is_rejected(field, value):
    """Reject empty security-critical inputs before token verification.

    Args:
        field: Required argument to invalidate.
        value: Empty replacement value.
    """
    kwargs = {
        "id_token": ID_TOKEN,
        "access_token": ACCESS_TOKEN,
        "nonce": NONCE,
        "client_id": CLIENT_ID,
        "discovery": FakeDiscovery(),
        "key_cache": FakeKeyCache(),
        "expected_issuer": ISSUER,
    }
    kwargs[field] = value
    with pytest.raises(IDTokenValidationError):
        await _verify_token(**kwargs)


@pytest.mark.asyncio
async def test_discovered_issuer_mismatch_is_rejected(monkeypatch):
    """Reject discovery metadata whose issuer differs from trusted configuration."""
    _mock_jwt_success(monkeypatch)
    with pytest.raises(IDTokenValidationError, match="issuer mismatch"):
        await _verify_token(discovery=FakeDiscovery(issuer="https://example.com"))


@pytest.mark.parametrize("algorithm", ["none", "HS256", ""])
@pytest.mark.asyncio
async def test_unsupported_jwt_algorithm_is_rejected(monkeypatch, algorithm):
    """Reject unsigned and unsupported JWT algorithms.

    Args:
        algorithm: Header algorithm to test against the RS256 allowlist.
    """
    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        lambda token: {"alg": algorithm, "kid": KID},
    )
    with pytest.raises(
        IDTokenValidationError, match="Unsupported ID token signing algorithm"
    ):
        await _verify_token()


@pytest.mark.parametrize("header", [{}, {"alg": "RS256"}, {"kid": ""}])
@pytest.mark.asyncio
async def test_missing_or_malformed_header_is_rejected(monkeypatch, header):
    """Reject JWT headers without an allowed algorithm or valid key ID.

    Args:
        header: Malformed or incomplete JWT header.
    """
    monkeypatch.setattr(verifier.jwt, "get_unverified_header", lambda token: header)
    expected_message = (
        "Unsupported ID token signing algorithm"
        if header.get("alg") != "RS256"
        else "Missing ID token signing key identifier"
    )
    with pytest.raises(IDTokenValidationError, match=expected_message):
        await _verify_token()


@pytest.mark.asyncio
async def test_malformed_jwt_header_is_rejected(monkeypatch):
    """Convert malformed JWT header errors into IDTokenValidationError."""
    def raise_jwt_error(token):
        raise JWTError("bad header")

    monkeypatch.setattr(verifier.jwt, "get_unverified_header", raise_jwt_error)
    with pytest.raises(IDTokenValidationError, match="Malformed ID token header"):
        await _verify_token(id_token="not-a-jwt")


@pytest.mark.asyncio
async def test_unknown_key_triggers_refresh(monkeypatch):
    """Refresh JWKS once when the initial cache lacks the token signing key."""
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[{"kid": "old-key", "kty": "RSA"}],
        refreshed_keys=[{"kid": KID, "kty": "RSA"}],
    )
    await _verify_token(key_cache=key_cache)
    assert key_cache.calls == [False, True]


@pytest.mark.asyncio
async def test_unknown_key_after_refresh_is_rejected(monkeypatch):
    """Reject an unknown signing key even after a forced JWKS refresh."""
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[{"kid": "old-key", "kty": "RSA"}],
        refreshed_keys=[{"kid": "still-not-the-key", "kty": "RSA"}],
    )
    with pytest.raises(IDTokenValidationError, match="Unknown ID token signing key"):
        await _verify_token(key_cache=key_cache)
    assert key_cache.calls == [False, True]


@pytest.mark.asyncio
async def test_ambiguous_matching_keys_are_rejected(monkeypatch):
    """Reject multiple cached signing keys sharing the same key identifier."""
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[{"kid": KID, "kty": "RSA"}, {"kid": KID, "kty": "RSA"}]
    )
    with pytest.raises(IDTokenValidationError, match="Ambiguous"):
        await _verify_token(key_cache=key_cache)


@pytest.mark.asyncio
async def test_ambiguous_keys_after_refresh_are_rejected(monkeypatch):
    """Reject duplicate matching signing keys discovered during JWKS refresh."""
    _mock_jwt_success(monkeypatch)
    key_cache = FakeKeyCache(
        keys=[{"kid": "old-key", "kty": "RSA"}],
        refreshed_keys=[{"kid": KID, "kty": "RSA"}, {"kid": KID, "kty": "RSA"}],
    )
    with pytest.raises(IDTokenValidationError, match="Ambiguous"):
        await _verify_token(key_cache=key_cache)
    assert key_cache.calls == [False, True]


@pytest.mark.asyncio
async def test_jwt_decode_error_is_wrapped(monkeypatch):
    """Translate signature or JWT decode errors to IDTokenValidationError."""
    monkeypatch.setattr(
        verifier.jwt,
        "get_unverified_header",
        lambda token: {"alg": "RS256", "kid": KID},
    )

    def raise_jwt_error(*args, **kwargs):
        raise JWTError("invalid signature")

    monkeypatch.setattr(verifier.jwt, "decode", raise_jwt_error)
    with pytest.raises(IDTokenValidationError, match="ID token validation failed"):
        await _verify_token()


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
async def test_invalid_claims_are_rejected(monkeypatch, claim, value, message):
    """Reject malformed nonce, timestamps, identity, and audience claims.

    Args:
        monkeypatch: Pytest monkeypatch fixture.
        claim: Name of the claim to invalidate.
        value: Invalid replacement value.
        message: Expected error-message fragment.
    """
    claims = _valid_claims(**{claim: value})
    _mock_jwt_success(monkeypatch, claims=claims)
    with pytest.raises(IDTokenValidationError, match=message):
        await _verify_token()


@pytest.mark.parametrize(
    ("claim", "message"),
    [
        ("exp", "timestamp: exp"),
        ("iat", "timestamp: iat"),
        ("sub", "claim: sub"),
    ],
)
@pytest.mark.asyncio
async def test_missing_required_claims_are_rejected(monkeypatch, claim, message):
    """Reject tokens missing expiration, issuance time, or subject.

    Args:
        monkeypatch: Pytest monkeypatch fixture.
        claim: Required claim to remove.
        message: Expected validation error fragment.
    """
    claims = _valid_claims()
    claims.pop(claim)
    _mock_jwt_success(monkeypatch, claims=claims)
    with pytest.raises(IDTokenValidationError, match=message):
        await _verify_token()


@pytest.mark.asyncio
async def test_optional_email_claims_may_be_omitted(monkeypatch):
    """Allow identity verification without optional email and verification flags."""
    claims = _valid_claims()
    claims.pop("email")
    claims.pop("email_verified")
    _mock_jwt_success(monkeypatch, claims=claims)
    identity = await _verify_token()
    assert identity.email is None
    assert identity.email_verified is None


def test_microsoft_expected_issuer_normalizes_uuid():
    """Normalize Microsoft tenant UUID casing when constructing trusted issuer."""
    tenant_id = "12345678-1234-5678-9ABC-123456789ABC"
    assert verifier.microsoft_expected_issuer(tenant_id) == (
        "https://login.microsoftonline.com/"
        "12345678-1234-5678-9abc-123456789abc/v2.0"
    )


@pytest.mark.parametrize("tenant_id", ["not-a-uuid", "", None])
def test_microsoft_expected_issuer_rejects_invalid_tenant(tenant_id):
    """Reject non-UUID and missing Microsoft tenant identifiers.

    Args:
        tenant_id: Invalid tenant identifier to test.
    """
    with pytest.raises(ValueError, match="valid UUID"):
        verifier.microsoft_expected_issuer(tenant_id)


def test_microsoft_tenant_mismatch_is_rejected():
    """Reject token tenant claims that differ from trusted issuer tenant."""
    expected_issuer = verifier.microsoft_expected_issuer(
        "12345678-1234-5678-9abc-123456789abc"
    )
    claims = {"tid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
    with pytest.raises(IDTokenValidationError, match="tenant mismatch"):
        verifier._validate_microsoft_tenant(claims, expected_issuer)


def test_microsoft_tenant_match_is_accepted():
    """Accept a Microsoft token tenant matching the issuer, regardless of case."""
    tenant_id = "12345678-1234-5678-9abc-123456789abc"
    expected_issuer = verifier.microsoft_expected_issuer(tenant_id)
    verifier._validate_microsoft_tenant({"tid": tenant_id.upper()}, expected_issuer)
