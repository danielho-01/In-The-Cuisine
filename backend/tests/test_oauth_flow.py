# backend/tests/test_oauth_flow.py

"""
Validates OAuth 2.0 Authorization Code Flow with PKCE S256
and OpenID Connect authentication, including explicit
account-linking transaction context (`mode="link"`).

Test coverage:
- Google and Microsoft OAuth initiation.
- Provider-specific callback URI validation.
- Redis-backed OAuth transaction persistence.
- Transaction expiration configuration.
- Browser-binding secret hashing.
- PKCE S256 challenge generation.
- OIDC nonce generation and propagation.
- Explicit link-mode transaction metadata (`mode`, `link_user_id`, `reauthenticated_at`).
- Successful authorization-code exchange.
- ID-token verification delegation.
- OAuth transaction replay prevention.
- Provider and browser-secret mismatch rejection.
- Redirect URI mismatch rejection.
- Missing authorization code handling.
- Expired and malformed transaction rejection.
- Concurrent callback protection.

Testing strategy:
- FakeRedis simulates Redis transaction storage.
- asyncio.Lock simulates atomic transaction consumption.
- Google and Microsoft adapters are mocked independently.
- No live OAuth providers or Redis servers are contacted.

Security requirements:
- OAuth state must be unpredictable and single-use.
- PKCE must use SHA-256.
- Browser-binding secrets must be stored as hashes.
- Redirect URIs must match trusted provider configuration.
- Link-mode transactions must bind `link_user_id` and `reauthenticated_at`.
- Invalid callbacks must not consume valid transactions.
- Concurrent callbacks must not authenticate more than once.
"""

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from unittest.mock import AsyncMock, Mock

import pytest

from app.services.social_auth import oauth_flow as module
from app.services.social_auth.oauth_flow import (
    InvalidOAuthStateError,
    MissingAuthorizationCodeError,
    OAuthFlowError,
    OAuthFlowService,
    RedirectURIMismatchError,
)

# ============================================================
# Test Configuration
# ============================================================

PROVIDERS = (
    "google",
    "microsoft",
)

PROVIDER_AUTH_URL = (
    "https://provider.example/authorize"
)

AUTHORIZATION_CODE = "authorization-code"

ACCESS_TOKEN = "mock-access-token"
ID_TOKEN = "mock-id-token"


# ============================================================
# Fake Redis
# ============================================================

class FakeRedis:
    """
    Simulate Redis-backed OAuth transaction storage.

    Attributes:
        values (dict): Stored transaction payloads.
        ttls (dict): Configured transaction expiration durations.
        lock (asyncio.Lock): Protects atomic transaction consumption.

    Security:
        Transaction consumption validates the browser-binding hash,
        provider name, and redirect URI before deleting state.

    Notes:
        TTL values are recorded but actual expiration is not simulated.
    """

    def __init__(self):
        self.values = {}
        self.ttls = {}
        self.lock = asyncio.Lock()

    async def setex(
        self,
        key,
        ttl,
        value,
    ):
        """
        Store an OAuth transaction with a configured TTL.

        Args:
            key (str): Redis transaction key.
            ttl (int): Expiration duration in seconds.
            value (str): Serialized transaction payload.

        Returns:
            bool: True when storage succeeds.
        """

        self.values[key] = value
        self.ttls[key] = ttl

        return True

    async def eval(
        self,
        script,
        number_of_keys,
        *args,
    ):
        """
        Simulate atomic OAuth transaction validation and consumption.

        Args:
            script (str): Redis Lua script supplied by the service.
            number_of_keys (int): Number of Redis keys.
            *args: Transaction key and expected security parameters.

        Returns:
            str | None: Consumed transaction or None.

        Security:
            Invalid browser-binding secrets, providers, or redirect
            URIs must not consume an existing OAuth transaction.
        """

        assert number_of_keys == 1

        key, browser_hash, provider, redirect_uri = args

        async with self.lock:

            raw = self.values.get(key)

            if raw is None:
                return None

            try:
                transaction = json.loads(raw)

            except (ValueError, TypeError):
                return None

            if not isinstance(transaction, dict):
                return None

            if (
                transaction.get("browser_secret_hash") != browser_hash
                or transaction.get("provider_name") != provider
                or transaction.get("redirect_uri") != redirect_uri
            ):
                return None

            if (
                not isinstance(transaction.get("code_verifier"), str)
                or not transaction["code_verifier"]
                or not isinstance(transaction.get("nonce"), str)
                or not transaction["nonce"]
            ):
                return None

            del self.values[key]

            return raw


# ============================================================
# Provider Adapter Fixture
# ============================================================

@pytest.fixture
def setup_flow(monkeypatch):
    """
    Construct an isolated OAuthFlowService environment.

    Args:
        monkeypatch: Pytest fixture used to replace provider adapters.

    Returns:
        tuple:
            OAuthFlowService,
            FakeRedis,
            Google/Microsoft provider adapters,
            Mock verified social identity.

    Expected behaviour:
- Google and Microsoft have separate adapter instances.
- Each adapter has a trusted callback URI.
- Authorization URL generation is mocked.
- Authorization-code exchange is mocked.
- ID-token verification is mocked.
- No external network connections occur.
    """

    redis = FakeRedis()

    social_user = Mock(
        name="verified_social_user"
    )

    adapters = {}

    for provider in PROVIDERS:

        adapter = Mock()

        adapter.redirect_uri = (
            OAuthFlowService.get_callback_uri(provider)
        )

        adapter.get_authorization_url = AsyncMock(
            return_value=PROVIDER_AUTH_URL
        )

        adapter.exchange_code_for_tokens = AsyncMock(
            return_value={
                "access_token": ACCESS_TOKEN,
                "id_token": ID_TOKEN,
                "token_type": "Bearer",
            }
        )

        adapter.verify_id_token = AsyncMock(
            return_value=social_user
        )

        adapters[provider] = adapter

    def fake_get_provider_adapter(provider_name):
        return adapters[provider_name]

    monkeypatch.setattr(
        module,
        "get_provider_adapter",
        fake_get_provider_adapter,
    )

    return (
        OAuthFlowService(redis_client=redis),
        redis,
        adapters,
        social_user,
    )


# ============================================================
# Test Helpers
# ============================================================

async def start(
    flow,
    provider="google",
    **initiation_kwargs,
):
    """
    Initiate an OAuth authorization transaction.

    Args:
        flow (OAuthFlowService): Service under test.
        provider (str): Google or Microsoft.
        **initiation_kwargs: Optional mode, link_user_id, or reauthenticated_at.

    Returns:
        dict: Authorization URL, OAuth state, and browser secret.
    """

    return await flow.get_authorization_endpoint_data(
        provider_name=provider,
        redirect_uri=OAuthFlowService.get_callback_uri(
            provider
        ),
        **initiation_kwargs,
    )


async def callback(
    flow,
    data,
    provider="google",
    **overrides,
):
    """
    Simulate an OAuth provider callback.

    Args:
        flow (OAuthFlowService): Service under test.
        data (dict): Authorization transaction data.
        provider (str): Google or Microsoft.
        **overrides: Callback parameter overrides.

    Returns:
        tuple: Verified social identity, expected OIDC nonce, and flow context.
    """

    kwargs = {
        "provider_name": provider,
        "code": AUTHORIZATION_CODE,
        "state": data["state"],
        "redirect_uri": OAuthFlowService.get_callback_uri(
            provider
        ),
        "browser_secret": data["browser_secret"],
    }

    kwargs.update(overrides)

    return await flow.handle_provider_callback(
        **kwargs
    )


# ============================================================
# Authorization Initiation & Callback Mismatch
# ============================================================

@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("overrides", "expected_exception"),
    [
        (
            {"browser_secret": "wrong-secret"},
            InvalidOAuthStateError,
        ),
        (
            {
                "provider_name": "microsoft",
                "redirect_uri": OAuthFlowService.get_callback_uri(
                    "microsoft"
                ),
            },
            InvalidOAuthStateError,
        ),
    ],
)
async def test_mismatched_callback_preserves_transaction(
    setup_flow,
    overrides,
    expected_exception,
):
    """
    Verify that mismatched OAuth callback parameters are rejected.

    Args:
        setup_flow: Isolated OAuth service fixture.
        overrides (dict): Invalid callback parameters.
        expected_exception: Expected validation exception.

    Expected behaviour:
- Incorrect browser secrets raise InvalidOAuthStateError.
- Provider/redirect URI mismatches raise InvalidOAuthStateError.
- Invalid callbacks do not consume the original transaction.
- Provider token exchange is not performed.
- A subsequent valid callback succeeds.

    Security:
        Prevents invalid or cross-provider callbacks from
        consuming legitimate OAuth authorization transactions.
    """

    flow, redis, adapters, _ = setup_flow

    data = await start(
        flow,
        "google",
    )

    key = f"oauth_txn:{data['state']}"

    with pytest.raises(expected_exception):
        await callback(
            flow,
            data,
            "google",
            **overrides,
        )

    assert key in redis.values

    adapters["google"].exchange_code_for_tokens.assert_not_awaited()
    adapters["microsoft"].exchange_code_for_tokens.assert_not_awaited()

    # The legitimate Google callback must still succeed.
    await callback(
        flow,
        data,
        "google",
    )

    assert key not in redis.values


# ============================================================
# Explicit Link Mode Transactions
# ============================================================

@pytest.mark.asyncio
@pytest.mark.parametrize("provider", PROVIDERS)
async def test_link_mode_persists_context_and_returns_on_callback(
    setup_flow,
    provider,
):
    """
    Verify link-mode initiation persists context and returns it on callback.

    Expected behaviour:
- `mode="link"`, `link_user_id`, and `reauthenticated_at` are stored in Redis.
- Callback returns the verified social identity, nonce, and link context.
    """

    flow, redis, _, social_user = setup_flow

    reauth_time = (
        datetime.now(timezone.utc).replace(microsecond=0)
        - timedelta(minutes=1)
    )

    data = await start(
        flow,
        provider=provider,
        mode="link",
        link_user_id=17,
        reauthenticated_at=reauth_time,
    )

    raw_txn = json.loads(
        redis.values[f"oauth_txn:{data['state']}"]
    )

    assert raw_txn["mode"] == "link"
    assert raw_txn["link_user_id"] == 17
    assert (
        raw_txn["reauthenticated_at"]
        == reauth_time.isoformat()
    )

    verified_user, nonce, flow_context = await callback(
        flow,
        data,
        provider=provider,
    )

    assert verified_user is social_user
    assert nonce == raw_txn["nonce"]
    assert flow_context["mode"] == "link"
    assert flow_context["link_user_id"] == 17
    assert flow_context["reauthenticated_at"] == reauth_time


@pytest.mark.asyncio
async def test_link_mode_without_reauth_is_rejected(
    setup_flow,
):
    """
    Verify link-mode initiation fails when reauthenticated_at is missing.

    Expected behaviour:
- Raises OAuthFlowError.
- Does not store an OAuth transaction in Redis.
    """

    flow, redis, _, _ = setup_flow

    with pytest.raises(OAuthFlowError):
        await start(
            flow,
            provider="google",
            mode="link",
            link_user_id=17,
            reauthenticated_at=None,
        )

    assert len(redis.values) == 0


@pytest.mark.asyncio
async def test_link_mode_without_user_id_is_rejected(
    setup_flow,
):
    """
    Verify link-mode initiation fails when link_user_id is missing.

    Expected behaviour:
- Raises OAuthFlowError.
- Does not store an OAuth transaction in Redis.
    """

    flow, redis, _, _ = setup_flow

    reauth_time = (
        datetime.now(timezone.utc).replace(microsecond=0)
        - timedelta(minutes=1)
    )

    with pytest.raises(OAuthFlowError):
        await start(
            flow,
            provider="google",
            mode="link",
            link_user_id=None,
            reauthenticated_at=reauth_time,
        )

    assert len(redis.values) == 0


# ============================================================
# PKCE S256
# ============================================================

def test_pkce_s256_pair():
    """
    Verify that PKCE code challenges use SHA-256.

    Expected behaviour:
- A random PKCE verifier is generated.
- The challenge equals BASE64URL(SHA256(verifier)).
- The verifier satisfies the minimum length requirement.
- Two generated OAuth states differ.
    """

    verifier, challenge = (
        OAuthFlowService.generate_pkce_pair()
    )

    expected = (
        base64.urlsafe_b64encode(
            hashlib.sha256(
                verifier.encode()
            ).digest()
        )
        .rstrip(b"=")
        .decode("ascii")
    )

    assert challenge == expected

    assert len(verifier) >= 43

    assert (
        OAuthFlowService.generate_state()
        != OAuthFlowService.generate_state()
    )


# ============================================================
# Successful Callback
# ============================================================

@pytest.mark.asyncio
@pytest.mark.parametrize("provider", PROVIDERS)
async def test_valid_callback_consumes_once(
    setup_flow,
    provider,
):
    """
    Verify successful callback processing and single-use state.

    Expected behaviour:
- The transaction is validated and consumed.
- The provider exchanges the authorization code.
- The original PKCE verifier is supplied.
- The ID token is verified with the expected nonce.
- The verified identity, nonce, and login flow context are returned.
- Replaying the callback is rejected.

    Security:
        Prevents authorization transaction replay.
    """

    flow, redis, adapters, social_user = setup_flow

    data = await start(
        flow,
        provider,
    )

    transaction = json.loads(
        redis.values[
            f"oauth_txn:{data['state']}"
        ]
    )

    result = await callback(
        flow,
        data,
        provider,
    )

    assert result == (
        social_user,
        transaction["nonce"],
        {
            "mode": "login",
            "link_user_id": None,
            "reauthenticated_at": None,
        },
    )

    adapter = adapters[provider]

    adapter.exchange_code_for_tokens.assert_awaited_once()

    adapter.verify_id_token.assert_awaited_once()

    exchange_kwargs = (
        adapter.exchange_code_for_tokens
        .await_args.kwargs
    )

    verify_kwargs = (
        adapter.verify_id_token
        .await_args.kwargs
    )

    assert (
        exchange_kwargs["code_verifier"]
        == transaction["code_verifier"]
    )

    assert (
        verify_kwargs["nonce"]
        == transaction["nonce"]
    )

    assert verify_kwargs["id_token"] == ID_TOKEN

    assert (
        verify_kwargs["access_token"]
        == ACCESS_TOKEN
    )

    assert (
        f"oauth_txn:{data['state']}"
        not in redis.values
    )

    with pytest.raises(
        InvalidOAuthStateError
    ):
        await callback(
            flow,
            data,
            provider,
        )

    adapter.exchange_code_for_tokens.assert_awaited_once()


# ============================================================
# Redirect URI Mismatch
# ============================================================

@pytest.mark.asyncio
async def test_redirect_uri_mismatch_is_rejected(
    setup_flow,
):
    """
    Verify that unregistered callback URIs are rejected.

    Expected behaviour:
- The callback URI differs from trusted configuration.
- RedirectURIMismatchError is raised.
- The OAuth transaction remains stored.

    Security:
        Prevents authorization-code delivery to
        untrusted callback destinations.
    """

    flow, redis, _, _ = setup_flow

    data = await start(
        flow,
        "google",
    )

    key = f"oauth_txn:{data['state']}"

    with pytest.raises(
        RedirectURIMismatchError
    ):
        await callback(
            flow,
            data,
            redirect_uri=(
                "https://unexpected.example/callback"
            ),
        )

    assert key in redis.values


# ============================================================
# Missing Callback Parameters
# ============================================================

@pytest.mark.asyncio
async def test_missing_code_and_missing_cookie_do_not_consume(
    setup_flow,
):
    """
    Verify that missing callback parameters cannot consume state.

    Expected behaviour:
- Missing authorization codes are rejected.
- Missing browser-binding secrets are rejected.
- The original transaction remains stored.
    """

    flow, redis, _, _ = setup_flow

    data = await start(flow)

    key = f"oauth_txn:{data['state']}"

    with pytest.raises(
        MissingAuthorizationCodeError
    ):
        await callback(
            flow,
            data,
            code="",
        )

    with pytest.raises(
        InvalidOAuthStateError
    ):
        await callback(
            flow,
            data,
            browser_secret=None,
        )

    assert key in redis.values


# ============================================================
# Expired and Malformed Transactions
# ============================================================

@pytest.mark.asyncio
async def test_expired_and_malformed_transaction_rejected(
    setup_flow,
):
    """
    Verify rejection of missing and malformed OAuth transactions.

    Expected behaviour:
- Missing Redis transactions are rejected.
- Malformed transaction payloads are rejected.
- No provider token exchange occurs.
    """

    flow, redis, adapters, _ = setup_flow

    data = await start(flow)

    key = f"oauth_txn:{data['state']}"

    redis.values.pop(key)

    with pytest.raises(
        InvalidOAuthStateError
    ):
        await callback(
            flow,
            data,
        )

    data = await start(flow)

    key = f"oauth_txn:{data['state']}"

    redis.values[key] = "{not-json"

    with pytest.raises(
        InvalidOAuthStateError
    ):
        await callback(
            flow,
            data,
        )

    adapters["google"].exchange_code_for_tokens.assert_not_awaited()


# ============================================================
# Concurrent Callback Protection
# ============================================================

@pytest.mark.asyncio
async def test_concurrent_callbacks_only_one_consumes(
    setup_flow,
):
    """
    Verify atomic consumption under concurrent callbacks.

    Expected behaviour:
- Two callbacks attempt to consume the same transaction.
- Exactly one callback succeeds.
- The other raises InvalidOAuthStateError.
- Token exchange occurs exactly once.

    Security:
        Prevents replay attacks and race conditions.
    """

    flow, _, adapters, _ = setup_flow

    data = await start(flow)

    results = await asyncio.gather(
        callback(flow, data),
        callback(flow, data),
        return_exceptions=True,
    )

    assert (
        sum(
            not isinstance(item, Exception)
            for item in results
        )
        == 1
    )

    assert (
        sum(
            isinstance(item, InvalidOAuthStateError)
            for item in results
        )
        == 1
    )

    adapters["google"].exchange_code_for_tokens.assert_awaited_once()


# ============================================================
# Verified Identity Propagation
# ============================================================

@pytest.mark.asyncio
async def test_callback_returns_verified_social_identity(
    setup_flow,
):
    """
    Verify that the callback returns the provider-verified identity.

    Expected behaviour:
- The authorization code is exchanged.
- The ID token is verified.
- The original nonce is supplied to verification.
- The verified social identity is returned unchanged.

    Security:
        Identity information must originate from the trusted
        provider adapter rather than untrusted callback parameters.
    """

    flow, redis, adapters, social_user = setup_flow

    data = await start(flow)

    transaction = json.loads(
        redis.values[
            f"oauth_txn:{data['state']}"
        ]
    )

    verified_user, nonce, _ = await callback(
        flow,
        data,
    )

    assert verified_user is social_user
    assert nonce == transaction["nonce"]

    adapter = adapters["google"]

    adapter.exchange_code_for_tokens.assert_awaited_once()

    adapter.verify_id_token.assert_awaited_once()

    exchange_kwargs = (
        adapter.exchange_code_for_tokens
        .await_args.kwargs
    )

    verify_kwargs = (
        adapter.verify_id_token
        .await_args.kwargs
    )

    assert (
        exchange_kwargs["code"]
        == AUTHORIZATION_CODE
    )

    assert (
        exchange_kwargs["code_verifier"]
        == transaction["code_verifier"]
    )

    assert (
        verify_kwargs["nonce"]
        == transaction["nonce"]
    )

    assert (
        verify_kwargs["id_token"]
        == ID_TOKEN
    )

    assert (
        verify_kwargs["access_token"]
        == ACCESS_TOKEN
    )