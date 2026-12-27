"""Cryptographic OIDC ID token tests using locally generated RSA keys."""

import time
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwt
from jose.utils import base64url_encode

from app.services.social_auth.base import IDTokenValidationError
from app.services.social_auth.verifier import verify_oidc_id_token

CLIENT_ID = "test-client-id"
NONCE = "test-nonce"
GOOGLE_ISSUER = "https://accounts.google.com"
TENANT_ID = "12345678-1234-5678-9abc-123456789abc"
MICROSOFT_ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
KID = "local-test-key"


class FakeDiscovery:
    def __init__(self, issuer):
        self.issuer = issuer

    async def get_metadata(self):
        return {"issuer": self.issuer}


class FakeKeyCache:
    def __init__(self, jwk):
        self.jwk = jwk
        self.calls = []

    async def get_keys(self, *, force_refresh=False):
        self.calls.append(force_refresh)
        return [self.jwk]


def _b64_integer(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64url_encode(raw).decode("ascii")


@pytest.fixture(scope="module")
def signing_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": KID,
        "use": "sig",
        "alg": "RS256",
        "n": _b64_integer(public_numbers.n),
        "e": _b64_integer(public_numbers.e),
    }
    return private_key, jwk


def _claims(issuer=GOOGLE_ISSUER, **overrides):
    now = int(time.time())
    claims = {
        "iss": issuer,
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


def _sign(private_key, claims):
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": KID})


async def _verify(token, jwk, issuer=GOOGLE_ISSUER):
    return await verify_oidc_id_token(
        id_token=token,
        nonce=NONCE,
        client_id=CLIENT_ID,
        discovery=FakeDiscovery(issuer),
        key_cache=FakeKeyCache(jwk),
        expected_issuer=issuer,
    )


@pytest.mark.asyncio
async def test_valid_google_rs256_token(signing_keys):
    private_key, jwk = signing_keys
    identity = await _verify(_sign(private_key, _claims()), jwk)
    assert identity.issuer == GOOGLE_ISSUER
    assert identity.subject == "user-123"
    assert identity.email == "user@example.com"
    assert identity.email_verified is True


@pytest.mark.asyncio
async def test_token_signed_by_untrusted_key_is_rejected(signing_keys):
    _, trusted_jwk = signing_keys
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = _sign(attacker_key, _claims())
    with pytest.raises(IDTokenValidationError, match="ID token validation failed"):
        await _verify(token, trusted_jwk)


@pytest.mark.parametrize(
    "changes",
    [
        {"exp": 1},
        {"aud": "another-client"},
        {"iss": "https://untrusted.example.test"},
        {"nonce": "wrong-nonce"},
    ],
    ids=["expired", "wrong-audience", "wrong-issuer", "wrong-nonce"],
)
@pytest.mark.asyncio
async def test_invalid_signed_claims_are_rejected(signing_keys, changes):
    private_key, jwk = signing_keys
    token = _sign(private_key, _claims(**changes))
    with pytest.raises(IDTokenValidationError):
        await _verify(token, jwk)


@pytest.mark.parametrize("missing", ["exp", "iat", "sub"])
@pytest.mark.asyncio
async def test_missing_required_signed_claims_are_rejected(signing_keys, missing):
    private_key, jwk = signing_keys
    claims = _claims()
    claims.pop(missing)
    with pytest.raises(IDTokenValidationError):
        await _verify(_sign(private_key, claims), jwk)


@pytest.mark.asyncio
async def test_valid_microsoft_single_tenant_token(signing_keys):
    private_key, jwk = signing_keys
    claims = _claims(issuer=MICROSOFT_ISSUER, tid=TENANT_ID)
    identity = await _verify(_sign(private_key, claims), jwk, MICROSOFT_ISSUER)
    assert identity.issuer == MICROSOFT_ISSUER
    assert identity.subject == "user-123"


@pytest.mark.asyncio
async def test_microsoft_wrong_tenant_is_rejected(signing_keys):
    private_key, jwk = signing_keys
    other_tenant = str(UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
    claims = _claims(issuer=MICROSOFT_ISSUER, tid=other_tenant)
    with pytest.raises(IDTokenValidationError, match="tenant mismatch"):
        await _verify(_sign(private_key, claims), jwk, MICROSOFT_ISSUER)
