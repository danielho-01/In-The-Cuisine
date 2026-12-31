# backend/tests/test_oidc_verifier_crypto.py

"""
Cryptographic OIDC ID-token verification tests.

Validates OpenID Connect ID-token verification using locally
generated RSA signing keys and real JWT cryptographic signatures.

Test coverage:
    - Valid Google RS256 ID-token verification.
    - Rejection of tokens signed by untrusted RSA keys.
    - Expired token rejection.
    - Incorrect audience rejection.
    - Incorrect issuer rejection.
    - OIDC nonce mismatch rejection.
    - Missing required JWT claims.
    - Microsoft single-tenant token verification.
    - Microsoft tenant mismatch rejection.
    - OIDC access-token hash (at_hash) verification.

Testing strategy:
    - Generate a local RSA key pair.
    - Sign JWTs using RS256.
    - Construct a trusted public JWK.
    - Replace network-based OIDC discovery with a fake.
    - Replace JWKS retrieval with a fake key cache.
    - Execute the production ID-token verifier.

Security requirements:
    - JWT signatures must be cryptographically verified.
    - Signing keys must originate from trusted JWKS data.
    - Token audience and issuer must match configuration.
    - Expired tokens must be rejected.
    - OIDC nonce must match the authorization transaction.
    - Required identity claims must be present.
    - Microsoft tenant identity must match the trusted tenant.
    - Access-token hashes must be validated when present.

No external identity provider or network connection is required.
"""

import base64
import hashlib
import time
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwt
from jose.utils import base64url_encode

from app.services.social_auth.base import IDTokenValidationError
from app.services.social_auth.verifier import (
    verify_oidc_id_token,
)

# ============================================================
# Test Configuration
# ============================================================

CLIENT_ID = "test-client-id"

NONCE = "test-nonce"

ACCESS_TOKEN = "test-access-token"

GOOGLE_ISSUER = "https://accounts.google.com"

TENANT_ID = "12345678-1234-5678-9abc-123456789abc"

MICROSOFT_ISSUER = (
    f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
)

KID = "local-test-key"


# ============================================================
# Fake OIDC Discovery
# ============================================================

class FakeDiscovery:
    """
    Simulate an OIDC discovery client.

    Args:
        issuer (str): Trusted issuer returned by discovery metadata.

    Attributes:
        issuer (str): Configured issuer.

    Security:
        Allows issuer validation without contacting an external
        identity provider.
    """

    def __init__(
        self,
        issuer,
    ):
        self.issuer = issuer

    async def get_metadata(self):
        """
        Return trusted OIDC discovery metadata.

        Returns:
            dict: Metadata containing the configured issuer.
        """

        return {
            "issuer": self.issuer,
        }


# ============================================================
# Fake JWKS Cache
# ============================================================

class FakeKeyCache:
    """
    Simulate a trusted JWKS signing-key cache.

    Args:
        jwk (dict): Public RSA JSON Web Key.

    Attributes:
        jwk (dict): Trusted signing key.
        calls (list): History of key retrieval requests.

    Security:
        Only the configured public key is returned.
        Tokens signed by unrelated private keys must fail.
    """

    def __init__(
        self,
        jwk,
    ):
        self.jwk = jwk
        self.calls = []

    async def get_keys(
        self,
        *,
        force_refresh=False,
    ):
        """
        Return the trusted signing key.

        Args:
            force_refresh (bool): Whether the caller requests a refresh.

        Returns:
            list[dict]: Trusted JWK entries.
        """

        self.calls.append(force_refresh)

        return [
            self.jwk,
        ]


# ============================================================
# RSA / JWK Helpers
# ============================================================

def _b64_integer(value):
    """
    Convert an RSA integer into Base64URL encoding.

    Args:
        value (int): RSA modulus or public exponent.

    Returns:
        str: Base64URL-encoded unsigned integer.
    """

    raw = value.to_bytes(
        (value.bit_length() + 7) // 8,
        "big",
    )

    return base64url_encode(
        raw
    ).decode("ascii")


def _calculate_at_hash(
    access_token: str,
) -> str:
    """
    Calculate the OIDC access-token hash for RS256.

    Args:
        access_token (str): OAuth access token associated with the ID token.

    Returns:
        str: Base64URL-encoded left half of the SHA-256 digest.

    Security:
        The at_hash claim binds the ID token to the corresponding
        OAuth access token.
    """

    digest = hashlib.sha256(
        access_token.encode("ascii")
    ).digest()

    left_half = digest[
        : len(digest) // 2
    ]

    return (
        base64.urlsafe_b64encode(left_half)
        .rstrip(b"=")
        .decode("ascii")
    )


# ============================================================
# RSA Signing Fixture
# ============================================================

@pytest.fixture(scope="module")
def signing_keys():
    """
    Generate an RSA signing key pair for cryptographic tests.

    Returns:
        tuple:
            RSA private key,
            trusted public JWK.

    Expected behaviour:
        - Generate a 2048-bit RSA key.
        - Use public exponent 65537.
        - Export the public modulus and exponent.
        - Construct an RS256-compatible JWK.

    Security:
        Private keys are generated locally and used only
        for test JWT signing.
    """

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    public_numbers = (
        private_key.public_key().public_numbers()
    )

    jwk = {
        "kty": "RSA",
        "kid": KID,
        "use": "sig",
        "alg": "RS256",
        "n": _b64_integer(
            public_numbers.n
        ),
        "e": _b64_integer(
            public_numbers.e
        ),
    }

    return private_key, jwk


# ============================================================
# JWT Claims Factory
# ============================================================

def _claims(
    issuer=GOOGLE_ISSUER,
    **overrides,
):
    """
    Construct valid baseline OIDC ID-token claims.

    Args:
        issuer (str): Expected token issuer.
        **overrides: Claims to override.

    Returns:
        dict: JWT claims containing standard OIDC fields.

    Expected behaviour:
        - Include issuer, subject, and audience.
        - Include expiration and issued-at timestamps.
        - Include the expected OIDC nonce.
        - Include optional verified email information.
    """

    now = int(
        time.time()
    )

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

    claims.update(
        overrides
    )

    return claims


# ============================================================
# JWT Signing Helper
# ============================================================

def _sign(
    private_key,
    claims,
):
    """
    Sign an OIDC ID token using RS256.

    Args:
        private_key: RSA private signing key.
        claims (dict): JWT claims to encode.

    Returns:
        str: Cryptographically signed JWT.
    """

    return jwt.encode(
        claims,
        private_key,
        algorithm="RS256",
        headers={
            "kid": KID,
        },
    )


# ============================================================
# Production Verifier Helper
# ============================================================

async def _verify(
    token,
    jwk,
    issuer=GOOGLE_ISSUER,
    *,
    access_token=ACCESS_TOKEN,
):
    """
    Verify a signed JWT using the production OIDC verifier.

    Args:
        token (str): Signed OIDC ID token.
        jwk (dict): Trusted public signing key.
        issuer (str): Trusted expected issuer.
        access_token (str): Associated OAuth access token.

    Returns:
        SocialIdentityClaims: Verified and normalized identity.

    Raises:
        IDTokenValidationError: If verification fails.

    Security:
        Uses real JWT signature verification.
        Access-token validation remains enabled.
    """

    return await verify_oidc_id_token(
        id_token=token,
        access_token=access_token,
        nonce=NONCE,
        client_id=CLIENT_ID,
        discovery=FakeDiscovery(
            issuer
        ),
        key_cache=FakeKeyCache(
            jwk
        ),
        expected_issuer=issuer,
    )


# ============================================================
# Google RS256 Verification
# ============================================================

@pytest.mark.asyncio
async def test_valid_google_rs256_token(
    signing_keys,
):
    """
    Verify that a correctly signed Google ID token is accepted.

    Expected behaviour:
        - The JWT signature validates against the trusted JWK.
        - The issuer and audience match trusted configuration.
        - The nonce matches the expected value.
        - Normalized identity claims are returned.
    """

    private_key, jwk = signing_keys

    token = _sign(
        private_key,
        _claims(),
    )

    identity = await _verify(
        token,
        jwk,
    )

    assert identity.issuer == GOOGLE_ISSUER

    assert identity.subject == "user-123"

    assert identity.email == "user@example.com"

    assert identity.email_verified is True


# ============================================================
# Untrusted Signing Key
# ============================================================

@pytest.mark.asyncio
async def test_token_signed_by_untrusted_key_is_rejected(
    signing_keys,
):
    """
    Verify rejection of tokens signed by untrusted RSA keys.

    Expected behaviour:
        - The token is signed using an unrelated private key.
        - The verifier receives only the trusted public JWK.
        - Signature verification fails.
        - IDTokenValidationError is raised.

    Security:
        Prevents acceptance of forged identity tokens.
    """

    _, trusted_jwk = signing_keys

    attacker_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    token = _sign(
        attacker_key,
        _claims(),
    )

    with pytest.raises(
        IDTokenValidationError,
        match="ID token validation failed",
    ):

        await _verify(
            token,
            trusted_jwk,
        )


# ============================================================
# Invalid Signed Claims
# ============================================================

@pytest.mark.parametrize(
    "changes",
    [
        {"exp": 1},
        {"aud": "another-client"},
        {"iss": "https://untrusted.example.test"},
        {"nonce": "wrong-nonce"},
    ],
    ids=[
        "expired",
        "wrong-audience",
        "wrong-issuer",
        "wrong-nonce",
    ],
)
@pytest.mark.asyncio
async def test_invalid_signed_claims_are_rejected(
    signing_keys,
    changes,
):
    """
    Verify rejection of signed tokens containing invalid claims.

    Args:
        signing_keys: RSA signing fixture.
        changes (dict): Invalid claims to apply.

    Expected behaviour:
        - Tokens with expired timestamps are rejected.
        - Tokens with incorrect audiences are rejected.
        - Tokens with incorrect issuers are rejected.
        - Tokens with incorrect nonces are rejected.

    Security:
        A valid cryptographic signature does not override
        invalid identity or authorization claims.
    """

    private_key, jwk = signing_keys

    token = _sign(
        private_key,
        _claims(
            **changes
        ),
    )

    with pytest.raises(
        IDTokenValidationError
    ):

        await _verify(
            token,
            jwk,
        )


# ============================================================
# Missing Required Claims
# ============================================================

@pytest.mark.parametrize(
    "missing",
    [
        "exp",
        "iat",
        "sub",
    ],
)
@pytest.mark.asyncio
async def test_missing_required_signed_claims_are_rejected(
    signing_keys,
    missing,
):
    """
    Verify rejection of signed tokens missing required claims.

    Args:
        signing_keys: RSA signing fixture.
        missing (str): Required JWT claim to remove.

    Expected behaviour:
        - Missing expiration is rejected.
        - Missing issued-at time is rejected.
        - Missing subject is rejected.

    Security:
        Prevents incomplete identity tokens from being accepted.
    """

    private_key, jwk = signing_keys

    claims = _claims()

    claims.pop(
        missing
    )

    token = _sign(
        private_key,
        claims,
    )

    with pytest.raises(
        IDTokenValidationError
    ):

        await _verify(
            token,
            jwk,
        )


# ============================================================
# Microsoft Single-Tenant Verification
# ============================================================

@pytest.mark.asyncio
async def test_valid_microsoft_single_tenant_token(
    signing_keys,
):
    """
    Verify that a valid Microsoft tenant-specific ID token is accepted.

    Expected behaviour:
        - The token signature validates.
        - The issuer matches the configured tenant.
        - The tid claim matches the trusted tenant UUID.
        - The normalized identity is returned.

    Security:
        Enforces tenant-specific Microsoft Entra ID authentication.
    """

    private_key, jwk = signing_keys

    claims = _claims(
        issuer=MICROSOFT_ISSUER,
        tid=TENANT_ID,
    )

    token = _sign(
        private_key,
        claims,
    )

    identity = await _verify(
        token,
        jwk,
        MICROSOFT_ISSUER,
    )

    assert identity.issuer == MICROSOFT_ISSUER

    assert identity.subject == "user-123"


# ============================================================
# Microsoft Tenant Mismatch
# ============================================================

@pytest.mark.asyncio
async def test_microsoft_wrong_tenant_is_rejected(
    signing_keys,
):
    """
    Verify that Microsoft tokens from unexpected tenants are rejected.

    Expected behaviour:
        - The token issuer matches the configured issuer.
        - The tid claim identifies a different tenant.
        - Tenant validation raises IDTokenValidationError.

    Security:
        Prevents cross-tenant identity acceptance.
    """

    private_key, jwk = signing_keys

    other_tenant = str(
        UUID(
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        )
    )

    claims = _claims(
        issuer=MICROSOFT_ISSUER,
        tid=other_tenant,
    )

    token = _sign(
        private_key,
        claims,
    )

    with pytest.raises(
        IDTokenValidationError,
        match="tenant mismatch",
    ):

        await _verify(
            token,
            jwk,
            MICROSOFT_ISSUER,
        )


# ============================================================
# OIDC Access-Token Hash Verification
# ============================================================

@pytest.mark.asyncio
async def test_valid_access_token_hash_is_accepted(
    signing_keys,
):
    """
    Verify that an ID token containing a valid at_hash is accepted.

    Expected behaviour:
        - The ID token contains an at_hash claim.
        - The hash corresponds to the supplied access token.
        - JWT signature verification succeeds.
        - The token is accepted.

    Security:
        Confirms the ID token is bound to the expected access token.
    """

    private_key, jwk = signing_keys

    claims = _claims(
        at_hash=_calculate_at_hash(
            ACCESS_TOKEN
        )
    )

    token = _sign(
        private_key,
        claims,
    )

    identity = await _verify(
        token,
        jwk,
        access_token=ACCESS_TOKEN,
    )

    assert identity.subject == "user-123"


@pytest.mark.asyncio
async def test_invalid_access_token_hash_is_rejected(
    signing_keys,
):
    """
    Verify that an ID token with an incorrect at_hash is rejected.

    Expected behaviour:
        - The ID token contains an at_hash claim.
        - The hash corresponds to a different access token.
        - JWT validation fails.
        - IDTokenValidationError is raised.

    Security:
        Prevents accepting an ID token paired with
        an unrelated OAuth access token.
    """

    private_key, jwk = signing_keys

    claims = _claims(
        at_hash=_calculate_at_hash(
            "different-access-token"
        )
    )

    token = _sign(
        private_key,
        claims,
    )

    with pytest.raises(
        IDTokenValidationError,
        match="ID token validation failed",
    ):

        await _verify(
            token,
            jwk,
            access_token=ACCESS_TOKEN,
        )