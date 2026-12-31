# backend/tests/test_social_linking.py

"""
Integration and unit tests for social authentication and account linking.

Validates:
- Social account creation
- Verified email requirements
- Existing email conflicts
- Soft-deleted account rejection
- Explicit account linking
- Reauthentication requirements
- Customer role restrictions
- Database uniqueness constraints

Uses synchronous SQLAlchemy sessions with PostgreSQL.
"""

import os
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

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


# ============================================================
# Test Database Configuration
# ============================================================

def _test_database_url() -> str:
    """
    Validate the PostgreSQL test database configuration.

    Tests must run exclusively against in_the_cuisine_test.
    """

    raw_url = os.environ.get("TEST_DATABASE_URL")

    if not raw_url:
        raise RuntimeError(
            "TEST_DATABASE_URL environment variable is not set."
        )

    url = make_url(raw_url)

    if (
        url.database != "in_the_cuisine_test"
        or url.get_backend_name() != "postgresql"
    ):
        raise RuntimeError(
            "Invalid test database configuration. "
            "Tests must use the PostgreSQL database "
            "'in_the_cuisine_test'."
        )

    # Convert the connection to the synchronous PostgreSQL driver.
    url = url.set(
        drivername="postgresql+psycopg2"
    )

    return url.render_as_string(
        hide_password=False
    )


# ============================================================
# Database Session Fixture
# ============================================================

@pytest.fixture
def db_session():
    """
    Provide an isolated synchronous database session.

    Each test:
    - Opens a database connection.
    - Begins an outer transaction.
    - Uses SAVEPOINT-based session isolation.
    - Rolls back the outer transaction after completion.

    Changes never persist beyond the test.
    """

    engine = create_engine(
        _test_database_url(),
        echo=False,
        pool_pre_ping=True,
    )

    try:

        with engine.connect() as connection:

            transaction = connection.begin()

            try:

                with Session(
                    bind=connection,
                    expire_on_commit=False,
                    join_transaction_mode="create_savepoint",
                ) as session:

                    yield session

            finally:

                if transaction.is_active:
                    transaction.rollback()

    finally:

        engine.dispose()


# ============================================================
# Test Helpers
# ============================================================

def _claims(
    subject: str,
    email: str | None,
    verified: bool | None = True,
    issuer: str = GOOGLE_ISSUER,
) -> SocialIdentityClaims:
    """Create normalized social identity claims."""

    return SocialIdentityClaims(
        issuer=issuer,
        subject=subject,
        email=email,
        email_verified=verified,
    )


def _user(
    db: Session,
    name: str,
    email: str,
    role: int = UserRole.CUSTOMER,
    **kwargs,
) -> User:
    """Insert and flush a test user."""

    user = User(
        name=name,
        email=email,
        role=role,
        **kwargs,
    )

    db.add(user)

    db.flush()

    return user


# ============================================================
# Social Authentication Tests
# ============================================================

def test_authenticate_new_social_customer(db_session):
    """New social identity creates a customer and mapping."""

    claims = _claims(
        "google_sub_12345",
        "newuser@example.com",
    )

    user = authenticate_social_identity(
        db_session,
        provider="google",
        claims=claims,
        customer_name="Jane Doe",
    )

    assert user.id is not None
    assert user.email == "newuser@example.com"
    assert user.name == "Jane Doe"
    assert user.role == UserRole.CUSTOMER
    assert user.hashed_password is None

    # Reauthentication must reuse the existing account.
    existing = authenticate_social_identity(
        db_session,
        provider="google",
        claims=claims,
    )

    assert existing.id == user.id

    result = db_session.execute(
        select(SocialIdentity).where(
            SocialIdentity.issuer == claims.issuer,
            SocialIdentity.provider_user_id == claims.subject,
        )
    )

    identity = result.scalar_one()

    assert identity.user_id == user.id
    assert identity.provider == "google"


def test_authenticate_unverified_email_fails(db_session):
    """Unverified email cannot create a social customer."""

    with pytest.raises(
        SocialAccountCreationError,
        match="Verified email is required",
    ):

        authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims(
                "google_sub_unverified",
                "unverified@example.com",
                False,
            ),
            customer_name="Unverified User",
        )


def test_authenticate_missing_email_fails(db_session):
    """Missing email prevents registration."""

    with pytest.raises(
        SocialAccountCreationError,
        match="Email is required",
    ):

        authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims(
                "google_sub_no_email",
                None,
            ),
            customer_name="No Email User",
        )


def test_authenticate_missing_customer_name_fails(db_session):
    """Customer name is required for new social accounts."""

    with pytest.raises(
        SocialAccountCreationError,
        match="Customer name is required",
    ):

        authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims(
                "google_sub_no_name",
                "noname@example.com",
            ),
            customer_name=None,
        )


def test_authenticate_existing_email_conflict(db_session):
    """Existing local accounts cannot be automatically linked."""

    _user(
        db_session,
        "Existing User",
        "conflict@example.com",
        hashed_password="fake_hash",
    )

    with pytest.raises(
        SocialAccountConflictError,
        match="sign in and explicitly link it",
    ):

        authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims(
                "google_sub_conflict",
                "conflict@example.com",
            ),
            customer_name="Conflicting Social User",
        )


def test_authenticate_case_insensitive_email_collision(db_session):
    """Email collision checks are case-insensitive."""

    _user(
        db_session,
        "Case User",
        "Test.User@Example.com",
        hashed_password="fake_hash",
    )

    with pytest.raises(SocialAccountConflictError):

        authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims(
                "google_sub_case_collision",
                "test.user@example.com",
            ),
            customer_name="Case Collision",
        )


def test_authenticate_soft_deleted_customer_rejects(db_session):
    """Soft-deleted accounts cannot authenticate through social login."""

    user = _user(
        db_session,
        "Deleted User",
        "deleted@example.com",
        hashed_password="fake_hash",
        deleted_at=datetime.now(UTC),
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

    db_session.flush()

    with pytest.raises(
        SocialAccountError,
        match="Linked customer account is unavailable",
    ):

        authenticate_social_identity(
            db_session,
            provider="google",
            claims=_claims(
                "google_sub_deleted",
                "deleted@example.com",
            ),
        )


# ============================================================
# Explicit Account Linking Tests
# ============================================================

def test_link_social_identity_success(db_session):
    """Authenticated customers can explicitly link identities."""

    user = _user(
        db_session,
        "Link User",
        "linkuser@example.com",
        hashed_password="fake_hash",
    )

    identity = link_social_identity(
        db_session,
        authenticated_user=user,
        reauthenticated_at=datetime.now(UTC),
        provider="google",
        claims=_claims(
            "google_sub_to_link",
            "linkuser@example.com",
        ),
    )

    assert identity.user_id == user.id
    assert identity.provider == "google"
    assert identity.provider_user_id == "google_sub_to_link"


def test_link_social_identity_stale_reauth_fails(db_session):
    """Stale reauthentication cannot authorize account linking."""

    user = _user(
        db_session,
        "Stale User",
        "stale@example.com",
        hashed_password="fake_hash",
    )

    with pytest.raises(
        SocialAccountLinkError,
        match="Recent reauthentication is required",
    ):

        link_social_identity(
            db_session,
            authenticated_user=user,
            reauthenticated_at=(
                datetime.now(UTC)
                - timedelta(minutes=10)
            ),
            provider="google",
            claims=_claims(
                "google_sub_stale",
                "stale@example.com",
            ),
        )


def test_link_social_identity_invalid_reauth_type_fails(db_session):
    """Invalid reauthentication timestamp types are rejected."""

    user = _user(
        db_session,
        "Bad Reauth User",
        "badreauth@example.com",
        hashed_password="fake_hash",
    )

    with pytest.raises(
        SocialAccountLinkError,
        match="Recent reauthentication is required",
    ):

        link_social_identity(
            db_session,
            authenticated_user=user,
            reauthenticated_at="not-a-datetime",  # type: ignore[arg-type]
            provider="google",
            claims=_claims(
                "google_sub_bad_reauth",
                "badreauth@example.com",
            ),
        )


def test_link_social_identity_non_customer_rejects(db_session):
    """Non-customer accounts cannot link social identities."""

    admin = _user(
        db_session,
        "Admin User",
        "admin@example.com",
        role=UserRole.ADMIN,
    )

    with pytest.raises(
        SocialAccountLinkError,
        match="Only customer accounts may be linked",
    ):

        link_social_identity(
            db_session,
            authenticated_user=admin,
            reauthenticated_at=datetime.now(UTC),
            provider="google",
            claims=_claims(
                "google_sub_admin_link",
                "admin@example.com",
            ),
        )


def test_link_identity_already_linked_to_another_customer_fails(db_session):
    """A social identity cannot be linked to multiple customers."""

    user_a = _user(
        db_session,
        "User A",
        "usera@example.com",
    )

    user_b = _user(
        db_session,
        "User B",
        "userb@example.com",
    )

    claims = _claims(
        "shared_google_sub",
        "usera@example.com",
    )

    now = datetime.now(UTC)

    link_social_identity(
        db_session,
        authenticated_user=user_a,
        reauthenticated_at=now,
        provider="google",
        claims=claims,
    )

    with pytest.raises(
        SocialAccountConflictError,
        match="Social identity is already linked",
    ):

        link_social_identity(
            db_session,
            authenticated_user=user_b,
            reauthenticated_at=now,
            provider="google",
            claims=claims,
        )


# ============================================================
# Database Constraint Tests
# ============================================================

def test_duplicate_social_identity_mapping_is_rejected(db_session):
    """Duplicate social identity mappings violate database uniqueness."""

    claims = _claims(
        "duplicate_sub_999",
        "duplicate@example.com",
    )

    authenticate_social_identity(
        db_session,
        provider="google",
        claims=claims,
        customer_name="Duplicate One",
    )

    user2 = _user(
        db_session,
        "Duplicate Two",
        "other@example.com",
    )

    # Flush existing valid records before opening the savepoint.
    db_session.flush()

    # Isolate the expected constraint violation.
    with pytest.raises(IntegrityError), db_session.begin_nested():

        db_session.add(
            SocialIdentity(
                user_id=user2.id,
                provider="google",
                issuer=claims.issuer,
                provider_user_id=claims.subject,
                email="other@example.com",
            )
        )

        db_session.flush()

    # The failed SAVEPOINT has been rolled back.
    # The outer test transaction remains usable.

    result = db_session.execute(
        select(SocialIdentity).where(
            SocialIdentity.issuer == claims.issuer,
            SocialIdentity.provider_user_id == claims.subject,
        )
    )

    assert len(result.scalars().all()) == 1


# ============================================================
# Microsoft Issuer Validation
# ============================================================

def test_microsoft_issuer_mismatch_rejects(db_session):
    """Invalid Microsoft tenant issuer URLs are rejected."""

    with pytest.raises(
        SocialAccountError,
        match="Invalid Microsoft tenant issuer",
    ):

        authenticate_social_identity(
            db_session,
            provider="microsoft",
            claims=_claims(
                "ms_sub_123",
                "msuser@example.com",
                issuer=(
                    "https://login.microsoftonline.com/"
                    "invalid-tenant/v2.0"
                ),
            ),
            customer_name="MS User",
        )