# backend\app\services\social_auth\linking.py
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.roles import UserRole
from app.models.social_identity import SocialIdentity
from app.models.user import User

from .base import AuthenticationError, SocialIdentityClaims, SocialProviderName


class SocialAccountError(AuthenticationError):
    """Base error for social identity/account mapping."""


class SocialAccountConflictError(SocialAccountError):
    """An existing account or identity requires explicit resolution."""


class SocialAccountCreationError(SocialAccountError):
    """The verified identity cannot create a customer account."""


class SocialAccountLinkError(SocialAccountError):
    """Explicit identity linking is not authorized or cannot proceed."""


def _validate_identity(provider: SocialProviderName, claims: SocialIdentityClaims) -> None:
    """Validate normalized, already-verified claims against the chosen provider."""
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
        if not claims.issuer.startswith(prefix) or not claims.issuer.endswith(suffix):
            raise SocialAccountError("Unexpected Microsoft issuer")
        tenant = claims.issuer[len(prefix):-len(suffix)]
        try:
            if str(UUID(tenant)) != tenant:
                raise ValueError("Noncanonical tenant ID")
        except ValueError as exc:
            raise SocialAccountError("Invalid Microsoft tenant issuer") from exc


async def _find_identity(
    db: AsyncSession, claims: SocialIdentityClaims
) -> SocialIdentity | None:
    result = await db.execute(
        select(SocialIdentity).where(
            SocialIdentity.issuer == claims.issuer,
            SocialIdentity.provider_user_id == claims.subject,
        )
    )
    return result.scalar_one_or_none()


async def _get_active_user(db: AsyncSession, user_id: int) -> User:
    user = await db.get(User, user_id)
    if user is None or user.deleted_at is not None:
        raise SocialAccountError("Linked customer account is unavailable")
    return user


async def authenticate_social_identity(
    db: AsyncSession,
    *,
    provider: SocialProviderName,
    claims: SocialIdentityClaims,
    customer_name: str | None = None,
) -> User:
    """Resolve an existing social login or stage a new social-only customer.

    The caller must pass claims produced by successful ID-token verification.
    This function flushes but never commits; the caller owns the transaction.
    Concurrent uniqueness conflicts propagate as IntegrityError; the caller
    must roll back and re-evaluate rather than blindly retrying creation.
    """
    _validate_identity(provider, claims)

    identity = await _find_identity(db, claims)
    if identity is not None:
        if identity.provider != provider:
            raise SocialAccountConflictError("Social provider mapping mismatch")
        return await _get_active_user(db, identity.user_id)

    if not isinstance(claims.email, str) or not claims.email.strip():
        raise SocialAccountCreationError("Email is required for registration")
    if claims.email_verified is not True:
        raise SocialAccountCreationError("Verified email is required for registration")
    if not isinstance(customer_name, str) or not customer_name.strip():
        raise SocialAccountCreationError("Customer name is required for registration")
    name = customer_name.strip()
    if len(name) > 100:
        raise SocialAccountCreationError("Customer name is too long")
    email = claims.email.strip()
    if len(email) > 255:
        raise SocialAccountCreationError("Customer email is too long")

    result = await db.execute(
        select(User.id).where(func.lower(User.email) == email.lower())
    )
    if result.first() is not None:
        raise SocialAccountConflictError(
            "An account with this email exists; sign in and explicitly link it"
        )

    user = User(
        name=name,
        email=email,
        hashed_password=None,
        role=UserRole.CUSTOMER,
    )
    db.add(user)
    await db.flush()
    db.add(
        SocialIdentity(
            user_id=user.id,
            provider=provider,
            issuer=claims.issuer,
            provider_user_id=claims.subject,
            email=email,
        )
    )
    await db.flush()
    return user


async def link_social_identity(
    db: AsyncSession,
    *,
    authenticated_user: User,
    reauthenticated_at: datetime,
    provider: SocialProviderName,
    claims: SocialIdentityClaims,
) -> SocialIdentity:
    """Stage an explicit social identity link after recent reauthentication.

    The caller must independently verify the user's session, the freshness of
    reauthentication, and the OIDC callback transaction before invoking this.
    Never accept reauthenticated_at directly from an untrusted HTTP request.
    """
    _validate_identity(provider, claims)
    if (
        not isinstance(reauthenticated_at, datetime)
        or reauthenticated_at.tzinfo is None
        or reauthenticated_at.utcoffset() is None
    ):
        raise SocialAccountLinkError("Recent reauthentication is required")
    now = datetime.now(timezone.utc)
    if not (now - timedelta(minutes=5) <= reauthenticated_at <= now):
        raise SocialAccountLinkError("Recent reauthentication is required")
    if authenticated_user.id is None:
        raise SocialAccountLinkError("An authenticated customer is required")

    user = await _get_active_user(db, authenticated_user.id)
    if user.role != UserRole.CUSTOMER:
        raise SocialAccountLinkError("Only customer accounts may be linked")

    existing = await _find_identity(db, claims)
    if existing is not None:
        if existing.provider != provider or existing.user_id != user.id:
            raise SocialAccountConflictError("Social identity is already linked")
        return existing

    identity = SocialIdentity(
        user_id=user.id,
        provider=provider,
        issuer=claims.issuer,
        provider_user_id=claims.subject,
        email=claims.email,
    )
    db.add(identity)
    await db.flush()
    return identity
