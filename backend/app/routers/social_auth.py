# backend/app/routers/social_auth.py
"""
Social authentication router for In The Cuisine.

Supports:
- Google OpenID Connect and Microsoft Entra ID.
- OAuth 2.0 Authorization Code Flow with PKCE S256.
- OIDC nonce verification.
- Redis-backed atomic OAuth transactions.
- State-specific browser-binding cookies.
- Secure social identity resolution and explicit account linking.
- Synchronous SQLAlchemy database transactions.
- Redis-backed application session issuance.

Security:
- Only supported OAuth providers are accepted.
- OAuth callbacks require valid state and browser binding.
- OAuth transaction validation is delegated to OAuthFlowService.
- Database transactions are rolled back on failure.
- Authentication cookies are attached only after session creation.
- Partially created refresh sessions are revoked on failure.
"""

from datetime import datetime, timedelta, timezone
import logging
import os
import re
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.redis import async_redis_client, redis_client
from app.database import get_db
from app.models.user import User
from app.services.auth_session import (
    AuthSessionService,
    SessionCreationError,
    SessionStorageError,
)
from app.services.social_auth.base import SocialIdentityClaims, SocialProviderName
from app.services.social_auth.linking import (
    SocialAccountConflictError,
    SocialAccountError,
    SocialAccountLinkError,
    authenticate_social_identity,
    link_social_identity,
)
from app.services.social_auth.oauth_flow import (
    OAuthFlowError,
    OAuthFlowService,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/auth/social",
    tags=["Social Authentication"],
)


# ============================================================
# Configuration
# ============================================================

FRONTEND_URL = os.getenv(
    "FRONTEND_URL",
    "http://localhost:5173",
).rstrip("/")

OAUTH_CALLBACK_BASE_URL = os.getenv(
    "OAUTH_CALLBACK_BASE_URL",
    "http://localhost:8000/auth/social/callback",
).rstrip("/")

SUPPORTED_PROVIDERS = {
    "google",
    "microsoft",
}

STATE_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]{32,128}$"
)

OAUTH_COOKIE_SECURE = (
    os.getenv("OAUTH_COOKIE_SECURE", "true").lower()
    == "true"
)

OAUTH_COOKIE_SAMESITE = "lax"

OAUTH_COOKIE_PATH = "/auth/social"

REAUTH_MAX_AGE = timedelta(minutes=5)


# ============================================================
# Shared Services & Dependencies
# ============================================================

auth_session_service = AuthSessionService(
    redis_client=redis_client,
    cookie_secure=OAUTH_COOKIE_SECURE,
)


def get_oauth_flow_service() -> OAuthFlowService:
    """
    Provide an OAuthFlowService instance.

    Returns:
        OAuthFlowService:
            Service configured with the shared asynchronous Redis client.
    """

    return OAuthFlowService(
        redis_client=async_redis_client,
    )


def get_current_user(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> User:
    """
    Resolve the authenticated user for explicit account linking.

    Replace or wire this to your project's session/token auth dependency
    so unauthenticated requests return 401 Unauthorized.
    """

    user_id = getattr(request.state, "user_id", None)
    if isinstance(user_id, bool) or not isinstance(user_id, int):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required to link a social account.",
        )

    user = db.get(User, user_id)
    if user is None or user.deleted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user account is unavailable.",
        )

    return user


def _get_session_reauth_timestamp(
    request: Request,
    current_user: User,
) -> datetime | None:
    """
    Extract a verified UTC reauthentication timestamp from the active session.

    Wire this to your session/reauth store if your session tracks recent
    password confirmation timestamps.
    """

    raw_reauth = getattr(request.state, "reauthenticated_at", None)
    if isinstance(raw_reauth, datetime):
        if raw_reauth.tzinfo is None or raw_reauth.utcoffset() is None:
            return None
        return raw_reauth.astimezone(timezone.utc)

    # Fallback if your session object stores last_reauth_at on request.state.
    if isinstance(raw_reauth, str) and raw_reauth:
        try:
            parsed = datetime.fromisoformat(raw_reauth)
        except ValueError:
            return None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)

    _ = current_user
    return None


# ============================================================
# Redirect Helpers
# ============================================================

def frontend_redirect(
    path: str,
    *,
    error: str | None = None,
    query_params: dict[str, str] | None = None,
) -> RedirectResponse:
    """
    Redirect the browser to the configured frontend.

    Args:
        path: Frontend route.
        error: Optional safe error identifier.
        query_params: Optional safe non-sensitive query parameters.

    Returns:
        RedirectResponse:
            HTTP 303 redirect to the frontend.
    """

    url = f"{FRONTEND_URL}{path}"
    params: dict[str, str] = {}

    if query_params:
        params.update(query_params)

    if error:
        params["error"] = error

    if params:
        url = f"{url}?{urlencode(params)}"

    return RedirectResponse(
        url=url,
        status_code=status.HTTP_303_SEE_OTHER,
    )


def clear_browser_binding_cookie(
    response: RedirectResponse,
    state: str,
) -> None:
    """
    Remove the state-specific OAuth browser-binding cookie.

    Args:
        response: HTTP response receiving the cookie deletion.
        state: Validated OAuth state identifier.
    """

    response.delete_cookie(
        key=f"oauth_browser_{state}",
        path=OAUTH_COOKIE_PATH,
        httponly=True,
        secure=OAUTH_COOKIE_SECURE,
        samesite=OAUTH_COOKIE_SAMESITE,
    )


def login_failure(
    error: str,
    state: str | None = None,
) -> RedirectResponse:
    """
    Redirect failed authentication attempts to the login page.

    Args:
        error: Safe authentication error identifier.
        state: Optional OAuth state used to clear the browser cookie.

    Returns:
        RedirectResponse:
            HTTP 303 redirect containing the error identifier.
    """

    response = frontend_redirect(
        "/login",
        error=error,
    )

    if state and STATE_PATTERN.fullmatch(state):
        clear_browser_binding_cookie(
            response,
            state,
        )

    return response


# ============================================================
# Database Transaction Helpers
# ============================================================

def resolve_social_user_transaction(
    db: Session,
    *,
    provider: SocialProviderName,
    claims: SocialIdentityClaims,
    customer_name: str,
) -> int:
    """
    Resolve a social identity within a database transaction.

    Args:
        db: Synchronous SQLAlchemy session.
        provider: Google or Microsoft provider identifier.
        claims: Previously verified social identity claims.
        customer_name: Name used when creating a new customer.

    Returns:
        int:
            Authenticated customer's database ID.

    Raises:
        SocialAccountError:
            If account creation or identity resolution fails.
        SQLAlchemyError:
            If database operations fail.
    """

    try:
        user = authenticate_social_identity(
            db,
            provider=provider,
            claims=claims,
            customer_name=customer_name,
        )

        db.flush()

        user_id = int(user.id)

        db.commit()

        return user_id

    except Exception:
        db.rollback()
        raise


def link_social_user_transaction(
    db: Session,
    *,
    link_user_id: int,
    reauthenticated_at: datetime,
    provider: SocialProviderName,
    claims: SocialIdentityClaims,
) -> int:
    """
    Link a verified social identity to an existing user inside a transaction.

    Args:
        db: Synchronous SQLAlchemy session.
        link_user_id: Target authenticated user ID from the OAuth transaction.
        reauthenticated_at: Verified UTC reauthentication timestamp.
        provider: Google or Microsoft provider identifier.
        claims: Previously verified social identity claims.

    Returns:
        int:
            Linked customer's database ID.
    """

    try:
        user = db.get(User, link_user_id)
        if user is None:
            raise SocialAccountLinkError(
                "Authenticated customer account not found."
            )

        link_social_identity(
            db,
            authenticated_user=user,
            reauthenticated_at=reauthenticated_at,
            provider=provider,
            claims=claims,
        )

        db.flush()
        user_id = int(user.id)
        db.commit()
        return user_id

    except Exception:
        db.rollback()
        raise


# ============================================================
# 1. Initiate OIDC Login
# ============================================================

@router.get(
    "/login/{provider}",
    summary="Initiate OIDC login redirect",
)
async def initiate_social_login(
    provider: str,
    oauth_service: Annotated[
        OAuthFlowService,
        Depends(get_oauth_flow_service),
    ],
) -> RedirectResponse:
    """
    Initiate Google or Microsoft authentication.
    """

    if provider not in SUPPORTED_PROVIDERS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported social authentication provider.",
        )

    redirect_uri = f"{OAUTH_CALLBACK_BASE_URL}/{provider}"

    try:
        flow_data = await oauth_service.get_authorization_endpoint_data(
            provider_name=provider,
            redirect_uri=redirect_uri,
            mode="login",
        )

    except Exception:
        logger.exception(
            "Failed to generate OIDC authorization endpoint data."
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Social authentication is currently unavailable.",
        ) from None

    state = flow_data["state"]
    browser_secret = flow_data["browser_secret"]

    response = RedirectResponse(
        url=flow_data["auth_url"],
        status_code=status.HTTP_302_FOUND,
    )

    response.set_cookie(
        key=f"oauth_browser_{state}",
        value=browser_secret,
        httponly=True,
        secure=OAUTH_COOKIE_SECURE,
        samesite=OAUTH_COOKIE_SAMESITE,
        max_age=600,
        path=OAUTH_COOKIE_PATH,
    )

    return response


# ============================================================
# 1b. Initiate Explicit Social Account Link
# ============================================================

@router.get(
    "/link/{provider}",
    summary="Initiate explicit social account linking",
)
async def initiate_social_link(
    provider: str,
    request: Request,
    current_user: Annotated[
        User,
        Depends(get_current_user),
    ],
    oauth_service: Annotated[
        OAuthFlowService,
        Depends(get_oauth_flow_service),
    ],
) -> RedirectResponse:
    """
    Initiate explicit Google or Microsoft account linking for an authenticated user.
    """

    if provider not in SUPPORTED_PROVIDERS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported social authentication provider.",
        )

    reauth_at = _get_session_reauth_timestamp(request, current_user)
    now = datetime.now(timezone.utc)
    if reauth_at is None or not (now - REAUTH_MAX_AGE <= reauth_at <= now):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recent reauthentication is required to link a social account.",
        )

    redirect_uri = f"{OAUTH_CALLBACK_BASE_URL}/{provider}"

    try:
        flow_data = await oauth_service.get_authorization_endpoint_data(
            provider_name=provider,
            redirect_uri=redirect_uri,
            mode="link",
            link_user_id=int(current_user.id),
            reauthenticated_at=reauth_at,
        )

    except Exception:
        logger.exception(
            "Failed to generate OIDC account-linking authorization data."
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Social account linking is currently unavailable.",
        ) from None

    state = flow_data["state"]
    browser_secret = flow_data["browser_secret"]

    response = RedirectResponse(
        url=flow_data["auth_url"],
        status_code=status.HTTP_302_FOUND,
    )

    response.set_cookie(
        key=f"oauth_browser_{state}",
        value=browser_secret,
        httponly=True,
        secure=OAUTH_COOKIE_SECURE,
        samesite=OAUTH_COOKIE_SAMESITE,
        max_age=600,
        path=OAUTH_COOKIE_PATH,
    )

    return response


# ============================================================
# 2. OIDC Callback
# ============================================================

@router.get(
    "/callback/{provider}",
    summary="Handle OIDC provider callback",
)
async def social_login_callback(
    provider: str,
    request: Request,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
    oauth_service: Annotated[
        OAuthFlowService,
        Depends(get_oauth_flow_service),
    ],
    code: str | None = Query(default=None),
    returned_state: str | None = Query(
        default=None,
        alias="state",
    ),
    error: str | None = Query(default=None),
) -> RedirectResponse:
    """
    Process a Google or Microsoft OIDC callback for login or explicit account linking.
    """

    # --------------------------------------------------------
    # 1. Validate Provider
    # --------------------------------------------------------

    if provider not in SUPPORTED_PROVIDERS:
        return login_failure(
            "unsupported_provider",
            returned_state,
        )

    # --------------------------------------------------------
    # 2. Handle Provider Errors
    # --------------------------------------------------------

    if error:
        mapped_error = (
            "access_denied"
            if error == "access_denied"
            else "provider_error"
        )

        logger.info(
            "Social authentication provider returned: %s",
            mapped_error,
        )

        return login_failure(
            mapped_error,
            returned_state,
        )

    # --------------------------------------------------------
    # 3. Validate Callback Parameters
    # --------------------------------------------------------

    if not code or not returned_state:
        return login_failure(
            "invalid_callback_parameters",
            returned_state,
        )

    if not STATE_PATTERN.fullmatch(returned_state):
        return frontend_redirect(
            "/login",
            error="invalid_state",
        )

    # --------------------------------------------------------
    # 4. Retrieve Browser-Binding Secret
    # --------------------------------------------------------

    browser_secret = request.cookies.get(
        f"oauth_browser_{returned_state}"
    )

    if not browser_secret:
        logger.warning(
            "Missing browser-binding cookie during social callback."
        )

        return login_failure(
            "expired_session",
            returned_state,
        )

    redirect_uri = f"{OAUTH_CALLBACK_BASE_URL}/{provider}"

    # --------------------------------------------------------
    # 5. Validate OAuth Callback
    # --------------------------------------------------------

    try:
        social_user, _expected_nonce, flow_context = (
            await oauth_service.handle_provider_callback(
                provider_name=provider,
                code=code,
                state=returned_state,
                redirect_uri=redirect_uri,
                browser_secret=browser_secret,
            )
        )

    except OAuthFlowError as exc:
        logger.warning(
            "OAuth validation failed: %s",
            type(exc).__name__,
        )

        return login_failure(
            "authentication_failed",
            returned_state,
        )

    except Exception:
        logger.exception(
            "Unexpected error during social callback handling."
        )

        return login_failure(
            "server_error",
            returned_state,
        )

    flow_mode = flow_context.get("mode", "login")

    # --------------------------------------------------------
    # 6a. Explicit Account Linking ("mode == 'link'")
    # --------------------------------------------------------

    if flow_mode == "link":
        link_user_id = flow_context.get("link_user_id")
        reauthenticated_at = flow_context.get("reauthenticated_at")

        if (
            isinstance(link_user_id, bool)
            or not isinstance(link_user_id, int)
            or not isinstance(reauthenticated_at, datetime)
        ):
            return login_failure(
                "authentication_failed",
                returned_state,
            )

        session_user_id = getattr(request.state, "user_id", None)
        if session_user_id is not None and session_user_id != link_user_id:
            logger.warning(
                "Session user mismatch during explicit social account link."
            )
            return login_failure(
                "authentication_failed",
                returned_state,
            )

        try:
            await run_in_threadpool(
                link_social_user_transaction,
                db,
                link_user_id=link_user_id,
                reauthenticated_at=reauthenticated_at,
                provider=provider,
                claims=social_user,
            )

        except SocialAccountLinkError:
            logger.warning(
                "Social account link rejected due to reauthentication or account state."
            )
            response = frontend_redirect(
                "/dashboard",
                error="reauth_required",
            )
            clear_browser_binding_cookie(response, returned_state)
            return response

        except SocialAccountConflictError:
            logger.warning(
                "Social account link conflict detected."
            )
            response = frontend_redirect(
                "/dashboard",
                error="account_conflict",
            )
            clear_browser_binding_cookie(response, returned_state)
            return response

        except SocialAccountError:
            logger.warning(
                "Social account validation failed during linking."
            )
            response = frontend_redirect(
                "/dashboard",
                error="account_validation_failed",
            )
            clear_browser_binding_cookie(response, returned_state)
            return response

        except IntegrityError:
            logger.warning(
                "Database integrity conflict during social account linking."
            )
            response = frontend_redirect(
                "/dashboard",
                error="database_conflict",
            )
            clear_browser_binding_cookie(response, returned_state)
            return response

        except SQLAlchemyError:
            logger.exception(
                "Database error during social account linking."
            )
            response = frontend_redirect(
                "/dashboard",
                error="database_error",
            )
            clear_browser_binding_cookie(response, returned_state)
            return response

        except Exception:
            logger.exception(
                "Unexpected error during social account linking."
            )
            response = frontend_redirect(
                "/dashboard",
                error="server_error",
            )
            clear_browser_binding_cookie(response, returned_state)
            return response

        response = frontend_redirect(
            "/dashboard",
            query_params={"linked": provider},
        )
        clear_browser_binding_cookie(
            response,
            returned_state,
        )
        return response

    # --------------------------------------------------------
    # 6b. Resolve Social Identity ("mode == 'login'")
    # --------------------------------------------------------

    try:
        user_id = await run_in_threadpool(
            resolve_social_user_transaction,
            db,
            provider=provider,
            claims=social_user,
            customer_name="Customer",
        )

    except SocialAccountConflictError:
        logger.warning(
            "Social account conflict during authentication."
        )

        return login_failure(
            "account_conflict",
            returned_state,
        )

    except SocialAccountError:
        logger.warning(
            "Social account validation failed."
        )

        return login_failure(
            "account_validation_failed",
            returned_state,
        )

    except IntegrityError:
        logger.warning(
            "Database integrity conflict during social authentication."
        )

        return login_failure(
            "database_conflict",
            returned_state,
        )

    except SQLAlchemyError:
        logger.exception(
            "Database error during social authentication."
        )

        return login_failure(
            "database_error",
            returned_state,
        )

    except Exception:
        logger.exception(
            "Unexpected error during social account linking."
        )

        return login_failure(
            "server_error",
            returned_state,
        )

    # --------------------------------------------------------
    # 7. Establish Application Session
    # --------------------------------------------------------

    session = None

    try:
        session = await run_in_threadpool(
            auth_session_service.issue_user_session,
            user_id=user_id,
        )

        response = frontend_redirect(
            "/dashboard"
        )

        auth_session_service.attach_session_cookies(
            response,
            session,
        )

        clear_browser_binding_cookie(
            response,
            returned_state,
        )

        return response

    except (
        SessionCreationError,
        SessionStorageError,
    ):
        logger.exception(
            "Session creation or storage failed."
        )

    except Exception:
        logger.exception(
            "Unexpected social authentication session failure."
        )

    # --------------------------------------------------------
    # 8. Revoke Partially Created Session
    # --------------------------------------------------------

    if session is not None:
        try:
            await run_in_threadpool(
                auth_session_service.revoke_refresh_token,
                raw_refresh_token=session.refresh_token,
                user_id=user_id,
            )

        except Exception:
            logger.exception(
                "Failed to revoke session after authentication failure."
            )

    return login_failure(
        "session_creation_failed",
        returned_state,
    )