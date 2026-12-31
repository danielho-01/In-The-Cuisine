# backend/app/services/social_auth/linking.py

from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.roles import UserRole
from app.models.social_identity import SocialIdentity
from app.models.user import User

from .base import (
    AuthenticationError,
    SocialIdentityClaims,
    SocialProviderName,
)


class SocialAccountError(AuthenticationError):
    """Base error for social identity/account mapping."""


class SocialAccountConflictError(SocialAccountError):
    """An existing account or identity requires explicit resolution."""


class SocialAccountCreationError(SocialAccountError):
    """The verified identity cannot create a customer account."""


class SocialAccountLinkError(SocialAccountError):
    """Explicit identity linking is not authorized or cannot proceed."""


def _validate_identity(
    provider: SocialProviderName,
    claims: SocialIdentityClaims,
) -> None:
    """Validate normalized, already-verified claims against the provider."""

    if provider not in ("google", "microsoft"):
        raise SocialAccountError("Unsupported social provider")

    if not isinstance(claims.subject, str) or not claims.subject.strip():
        raise SocialAccountError("Missing social identity subject")

    if not isinstance(claims.issuer, str) or not claims.issuer:
        raise SocialAccountError("Missing social identity issuer")

    if provider == "google":
        if claims.issuer != "https://accounts.google.com":
            raise SocialAccountError("Unexpected Google issuer")

    else:
        prefix = "https://login.microsoftonline.com/"
        suffix = "/v2.0"

        if (
            not claims.issuer.startswith(prefix)
            or not claims.issuer.endswith(suffix)
        ):
            raise SocialAccountError("Unexpected Microsoft issuer")

        tenant = claims.issuer[len(prefix):-len(suffix)]

        try:
            if str(UUID(tenant)) != tenant:
                raise ValueError("Noncanonical tenant ID")

        except ValueError as exc:
            raise SocialAccountError(
                "Invalid Microsoft tenant issuer"
            ) from exc


def _find_identity(
    db: Session,
    claims: SocialIdentityClaims,
) -> SocialIdentity | None:
    """Find an existing social identity using issuer and subject."""

    result = db.execute(
        select(SocialIdentity).where(
            SocialIdentity.issuer == claims.issuer,
            SocialIdentity.provider_user_id == claims.subject,
        )
    )

    return result.scalar_one_or_none()


def _get_active_user(
    db: Session,
    user_id: int,
) -> User:
    """Retrieve an existing, non-deleted customer account."""

    user = db.get(User, user_id)

    if user is None or user.deleted_at is not None:
        raise SocialAccountError(
            "Linked customer account is unavailable"
        )

    return user


def authenticate_social_identity(
    db: Session,
    *,
    provider: SocialProviderName,
    claims: SocialIdentityClaims,
    customer_name: str | None = None,
) -> User:
    """
    Resolve an existing social login or stage a new social-only customer.

    Requirements:
    - Claims must already have passed OIDC ID-token verification.
    - Existing identities are resolved by issuer and subject.
    - Existing email accounts are never automatically linked.
    - New accounts require a verified email and customer name.
    - Database changes are flushed but never committed.

    Transaction ownership belongs to the caller.

    Concurrent uniqueness conflicts propagate as IntegrityError.
    The caller must roll back before attempting further database work.
    """

    _validate_identity(provider, claims)

    # --------------------------------------------------------
    # 1. Check whether the social identity already exists
    # --------------------------------------------------------

    identity = _find_identity(db, claims)

    if identity is not None:

        if identity.provider != provider:
            raise SocialAccountConflictError(
                "Social provider mapping mismatch"
            )

        return _get_active_user(
            db,
            identity.user_id,
        )

    # --------------------------------------------------------
    # 2. Validate registration requirements
    # --------------------------------------------------------

    if (
        not isinstance(claims.email, str)
        or not claims.email.strip()
    ):
        raise SocialAccountCreationError(
            "Email is required for registration"
        )

    if claims.email_verified is not True:
        raise SocialAccountCreationError(
            "Verified email is required for registration"
        )

    if (
        not isinstance(customer_name, str)
        or not customer_name.strip()
    ):
        raise SocialAccountCreationError(
            "Customer name is required for registration"
        )

    name = customer_name.strip()

    if len(name) > 100:
        raise SocialAccountCreationError(
            "Customer name is too long"
        )

    email = claims.email.strip()

    if len(email) > 255:
        raise SocialAccountCreationError(
            "Customer email is too long"
        )

    # --------------------------------------------------------
    # 3. Prevent automatic linking by email
    # --------------------------------------------------------

    result = db.execute(
        select(User.id).where(
            func.lower(User.email) == email.lower()
        )
    )

    if result.first() is not None:
        raise SocialAccountConflictError(
            "An account with this email exists; "
            "sign in and explicitly link it"
        )

    # --------------------------------------------------------
    # 4. Create the social-only customer
    # --------------------------------------------------------

    user = User(
        name=name,
        email=email,
        hashed_password=None,
        role=UserRole.CUSTOMER,
    )

    db.add(user)

    # Flush to obtain the generated user ID.
    # This does not commit the transaction.
    db.flush()

    # --------------------------------------------------------
    # 5. Create the associated social identity
    # --------------------------------------------------------

    identity = SocialIdentity(
        user_id=user.id,
        provider=provider,
        issuer=claims.issuer,
        provider_user_id=claims.subject,
        email=email,
    )

    db.add(identity)

    db.flush()

    return user


def link_social_identity(
    db: Session,
    *,
    authenticated_user: User,
    reauthenticated_at: datetime,
    provider: SocialProviderName,
    claims: SocialIdentityClaims,
) -> SocialIdentity:
    """
    Stage an explicit social identity link after recent reauthentication.

    Security requirements:
    - The caller must verify the authenticated session.
    - The caller must verify recent reauthentication.
    - The caller must validate the OIDC callback transaction.
    - The reauthentication timestamp must be trusted.
    - Only active customer accounts may be linked.
    - Existing identities cannot be transferred between users.

    This function flushes but does not commit.
    """

    _validate_identity(provider, claims)

    # --------------------------------------------------------
    # 1. Validate reauthentication timestamp
    # --------------------------------------------------------

    if (
        not isinstance(reauthenticated_at, datetime)
        or reauthenticated_at.tzinfo is None
        or reauthenticated_at.utcoffset() is None
    ):
        raise SocialAccountLinkError(
            "Recent reauthentication is required"
        )

    now = datetime.now(timezone.utc)

    if not (
        now - timedelta(minutes=5)
        <= reauthenticated_at
        <= now
    ):
        raise SocialAccountLinkError(
            "Recent reauthentication is required"
        )

    # --------------------------------------------------------
    # 2. Validate the authenticated customer
    # --------------------------------------------------------

    if authenticated_user.id is None:
        raise SocialAccountLinkError(
            "An authenticated customer is required"
        )

    user = _get_active_user(
        db,
        authenticated_user.id,
    )

    if user.role != UserRole.CUSTOMER:
        raise SocialAccountLinkError(
            "Only customer accounts may be linked"
        )

    # --------------------------------------------------------
    # 3. Check existing social identity
    # --------------------------------------------------------

    existing = _find_identity(
        db,
        claims,
    )

    if existing is not None:

        if (
            existing.provider != provider
            or existing.user_id != user.id
        ):
            raise SocialAccountConflictError(
                "Social identity is already linked"
            )

        return existing

    # --------------------------------------------------------
    # 4. Create the explicit identity link
    # --------------------------------------------------------

    identity = SocialIdentity(
        user_id=user.id,
        provider=provider,
        issuer=claims.issuer,
        provider_user_id=claims.subject,
        email=claims.email,
    )

    db.add(identity)

    db.flush()

    return identity