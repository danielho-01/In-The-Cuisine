# backend/tests/test_social_linking.py
"""
Integration and unit tests for social authentication and account linking flows.
Validates authentication rules, account creation constraints, email conflicts,
reauthentication checks, and database-level unique constraints using PostgreSQL.
"""

import os
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.core.roles import UserRole
from app.models.social_identity import SocialIdentity
from app.models.user import User
from app.services.social_auth.base import SocialIdentityClaims
from app.services.social_auth.linking import (
    SocialAccountConflictError,
    SocialAccountCreationError,
    SocialAccountError,
    SocialAccountLinkError,
    authenticate_social_identity,
    link_social_identity,
)

GOOGLE_ISSUER = "https://accounts.google.com"


def _test_database_url() -> str:
    """
    Validate and construct the asynchronous PostgreSQL test database URL.

    Ensures that tests run exclusively against the designated 'in_the_cuisine_test'
    database to prevent accidental data loss in development or production environments.

    Returns:
        str: The fully formatted asyncpg database URL.

    Raises:
        RuntimeError: If the environment variable is missing or points to an invalid database/dialect.
    """
    raw_url = os.environ.get("TEST_DATABASE_URL")
    if not raw_url:
        raise RuntimeError("TEST_DATABASE_URL environment variable is not set.")
    
    url = make_url(raw_url)
    if url.database != "in_the_cuisine_test" or url.get_backend_name() != "postgresql":
        raise RuntimeError(
            f"Invalid test database configuration detected (database: '{url.database}', dialect: '{url.get_backend_name()}'). "
            "Tests must strictly use the PostgreSQL database named 'in_the_cuisine_test'."
        )
    return url.set(drivername="postgresql+asyncpg")


@pytest_asyncio.fixture
async def db_session() -> AsyncSession:
    """
    Provide an isolated transactional database session for each test.

    Binds to an asynchronous test engine, begins an outer transaction, and sets up
    a nested savepoint for each test session. Rolls back all changes after the test
    completes to maintain a clean database state across test runs.
    """
    engine = create_async_engine(_test_database_url(), echo=False)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            try:
                async with AsyncSession(
                    bind=connection,
                    expire_on_commit=False,
                    join_transaction_mode="create_savepoint",
                ) as session:
                    yield session
            finally:
                if transaction.is_active:
                    await transaction.rollback()
    finally:
        await engine.dispose()


def _claims(
    subject: str,
    email: str | None,
    verified: bool | None = True,
    issuer: str = GOOGLE_ISSUER,
) -> SocialIdentityClaims:
    """
    Factory helper to construct mock SocialIdentityClaims for authentication tests.

    Args:
        subject (str): The unique provider subject ID for the user.
        email (str | None): The email address associated with the social account.
        verified (bool | None): Whether the email address is verified by the provider.
        issuer (str): The token issuer URL (defaults to Google Issuer).

    Returns:
        SocialIdentityClaims: Populated claims object mimicking OAuth provider payloads.
    """
    return SocialIdentityClaims(
        issuer=issuer, subject=subject, email=email, email_verified=verified
    )


async def _user(
    db: AsyncSession,
    name: str,
    email: str,
    role: int = UserRole.CUSTOMER,
    **kwargs,
) -> User:
    """
    Helper fixture to insert and flush a test user record into the database.

    Args:
        db (AsyncSession): The active database session.
        name (str): The display name of the user.
        email (str): The email address of the user.
        role (int): The role assignment (defaults to UserRole.CUSTOMER).
        **kwargs: Additional user attributes.

    Returns:
        User: The newly created and flushed user instance.
    """
    user = User(name=name, email=email, role=role, **kwargs)
    db.add(user)
    await db.flush()
    return user


@pytest.mark.asyncio
async def test_authenticate_new_social_customer(db_session):
    """Verify that a brand new social identity successfully creates a customer account and identity mapping."""
    claims = _claims("google_sub_12345", "newuser@example.com")
    user = await authenticate_social_identity(
        db_session, provider="google", claims=claims, customer_name="Jane Doe"
    )
    assert user.id is not None
    assert user.email == "newuser@example.com"
    assert user.name == "Jane Doe"
    assert user.role == UserRole.CUSTOMER
    assert user.hashed_password is None

    # Subsequent authentication with the same claims should retrieve the existing user.
    existing = await authenticate_social_identity(
        db_session, provider="google", claims=claims
    )
    assert existing.id == user.id

    result = await db_session.execute(
        select(SocialIdentity).where(
            SocialIdentity.issuer == claims.issuer,
            SocialIdentity.provider_user_id == claims.subject,
        )
    )
    identity = result.scalar_one()
    assert identity.user_id == user.id
    assert identity.provider == "google"


@pytest.mark.asyncio
async def test_authenticate_unverified_email_fails(db_session):
    """Ensure authentication fails if the social identity email address is unverified."""
    with pytest.raises(SocialAccountCreationError, match="Verified email is required"):
        await authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims("google_sub_unverified", "unverified@example.com", False),
            customer_name="Unverified User",
        )


@pytest.mark.asyncio
async def test_authenticate_missing_email_fails(db_session):
    """Ensure authentication fails if the social claims do not contain an email address."""
    with pytest.raises(SocialAccountCreationError, match="Email is required"):
        await authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims("google_sub_no_email", None),
            customer_name="No Email User",
        )


@pytest.mark.asyncio
async def test_authenticate_missing_customer_name_fails(db_session):
    """Ensure authentication fails for new users if a customer display name is not provided."""
    with pytest.raises(SocialAccountCreationError, match="Customer name is required"):
        await authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims("google_sub_no_name", "noname@example.com"),
            customer_name=None,
        )


@pytest.mark.asyncio
async def test_authenticate_existing_email_conflict(db_session):
    """Verify that social authentication conflicts when an existing local account uses the same email."""
    await _user(db_session, "Existing User", "conflict@example.com", hashed_password="fake_hash")
    with pytest.raises(SocialAccountConflictError, match="sign in and explicitly link it"):
        await authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims("google_sub_conflict", "conflict@example.com"),
            customer_name="Conflicting Social User",
        )


@pytest.mark.asyncio
async def test_authenticate_case_insensitive_email_collision(db_session):
    """Ensure email collision checks handle casing variations correctly (case-insensitive)."""
    await _user(db_session, "Case User", "Test.User@Example.com", hashed_password="fake_hash")
    with pytest.raises(SocialAccountConflictError):
        await authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims("google_sub_case_collision", "test.user@example.com"),
            customer_name="Case Collision",
        )


@pytest.mark.asyncio
async def test_authenticate_soft_deleted_customer_rejects(db_session):
    """Verify that authentication rejects attempts to sign in via social identity for soft-deleted accounts."""
    user = await _user(
        db_session,
        "Deleted User",
        "deleted@example.com",
        hashed_password="fake_hash",
        deleted_at=datetime.now(timezone.utc),
    )
    db_session.add(
        SocialIdentity(
            user_id=user.id,
            provider="google",
            issuer=GOOGLE_ISSUER,
            provider_user_id="google_sub_deleted",
            email="deleted@example.com",
        )
    )
    await db_session.flush()

    with pytest.raises(SocialAccountError, match="Linked customer account is unavailable"):
        await authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims("google_sub_deleted", "deleted@example.com"),
        )


@pytest.mark.asyncio
async def test_link_social_identity_success(db_session):
    """Verify that an authenticated user can successfully link a new social identity to their account."""
    user = await _user(db_session, "Link User", "linkuser@example.com", hashed_password="fake_hash")
    identity = await link_social_identity(
        db_session,
        authenticated_user=user,
        reauthenticated_at=datetime.now(timezone.utc),
        provider="google",
        claims=_claims("google_sub_to_link", "linkuser@example.com"),
    )
    assert identity.user_id == user.id
    assert identity.provider == "google"
    assert identity.provider_user_id == "google_sub_to_link"


@pytest.mark.asyncio
async def test_link_social_identity_stale_reauth_fails(db_session):
    """Ensure linking fails if the user's reauthentication timestamp is stale/outdated."""
    user = await _user(db_session, "Stale User", "stale@example.com", hashed_password="fake_hash")
    with pytest.raises(SocialAccountLinkError, match="Recent reauthentication is required"):
        await link_social_identity(
            db_session,
            authenticated_user=user,
            reauthenticated_at=datetime.now(timezone.utc) - timedelta(minutes=10),
            provider="google",
            claims=_claims("google_sub_stale", "stale@example.com"),
        )


@pytest.mark.asyncio
async def test_link_social_identity_invalid_reauth_type_fails(db_session):
    """Ensure linking rejects invalid or non-datetime reauthentication timestamp types."""
    user = await _user(db_session, "Bad Reauth User", "badreauth@example.com", hashed_password="fake_hash")
    with pytest.raises(SocialAccountLinkError, match="Recent reauthentication is required"):
        await link_social_identity(
            db_session,
            authenticated_user=user,
            reauthenticated_at="not-a-datetime",  # type: ignore[arg-type]
            provider="google",
            claims=_claims("google_sub_bad_reauth", "badreauth@example.com"),
        )


@pytest.mark.asyncio
async def test_link_social_identity_non_customer_rejects(db_session):
    """Verify that non-customer roles (e.g., ADMIN) cannot link social identities."""
    admin = await _user(db_session, "Admin User", "admin@example.com", role=UserRole.ADMIN)
    with pytest.raises(SocialAccountLinkError, match="Only customer accounts may be linked"):
        await link_social_identity(
            db_session,
            authenticated_user=admin,
            reauthenticated_at=datetime.now(timezone.utc),
            provider="google",
            claims=_claims("google_sub_admin_link", "admin@example.com"),
        )


@pytest.mark.asyncio
async def test_link_identity_already_linked_to_another_customer_fails(db_session):
    """Ensure a social identity already linked to one customer account cannot be linked to another."""
    user_a = await _user(db_session, "User A", "usera@example.com")
    user_b = await _user(db_session, "User B", "userb@example.com")
    claims = _claims("shared_google_sub", "usera@example.com")
    now = datetime.now(timezone.utc)

    await link_social_identity(
        db_session,
        authenticated_user=user_a,
        reauthenticated_at=now,
        provider="google",
        claims=claims,
    )

    with pytest.raises(SocialAccountConflictError, match="Social identity is already linked"):
        await link_social_identity(
            db_session,
            authenticated_user=user_b,
            reauthenticated_at=now,
            provider="google",
            claims=claims,
        )


@pytest.mark.asyncio
async def test_duplicate_social_identity_mapping_is_rejected(db_session):
    """Verify database-level unique constraint violations trigger IntegrityError on duplicate identity mapping."""
    claims = _claims("duplicate_sub_999", "duplicate@example.com")
    await authenticate_social_identity(
        db_session, provider="google", claims=claims, customer_name="Duplicate One"
    )
    user2 = await _user(db_session, "Duplicate Two", "other@example.com")

    # Isolate the expected database constraint violation in a nested SAVEPOINT.
    async with db_session.begin_nested() as nested:
        db_session.add(
            SocialIdentity(
                user_id=user2.id,
                provider="google",
                issuer=claims.issuer,
                provider_user_id=claims.subject,
                email="other@example.com",
            )
        )
        with pytest.raises(IntegrityError):
            await db_session.flush()
        await nested.rollback()

    # Confirm the original mapping remains intact and the session is still healthy.
    result = await db_session.execute(
        select(SocialIdentity).where(
            SocialIdentity.issuer == claims.issuer,
            SocialIdentity.provider_user_id == claims.subject,
        )
    )
    assert len(result.scalars().all()) == 1


@pytest.mark.asyncio
async def test_microsoft_issuer_mismatch_rejects(db_session):
    """Ensure authentication rejects tokens with invalid or unexpected tenant issuer URLs."""
    with pytest.raises(SocialAccountError, match="Invalid Microsoft tenant issuer"):
        await authenticate_social_identity(
            db_session,
            provider="microsoft",
            claims=_claims(
                "ms_sub_123",
                "msuser@example.com",
                issuer="https://login.microsoftonline.com/invalid-tenant/v2.0",
            ),
            customer_name="MS User",
        )