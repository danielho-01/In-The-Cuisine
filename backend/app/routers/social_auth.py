# backend/app/routers/social_auth.py

"""
Social authentication router for In The Cuisine.

Supports:
    - Google OpenID Connect and Microsoft Entra ID.
    - OAuth 2.0 Authorization Code Flow with PKCE S256.
    - OIDC nonce verification.
    - Redis-backed atomic OAuth transactions.
    - State-specific browser-binding cookies.
    - Secure social identity resolution.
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
from app.services.auth_session import (
    AuthSessionService,
    SessionCreationError,
    SessionStorageError,
)
from app.services.social_auth.base import SocialIdentityClaims, SocialProviderName
from app.services.social_auth.linking import (
    SocialAccountConflictError,
    SocialAccountError,
    authenticate_social_identity,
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


# ============================================================
# Shared Services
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


# ============================================================
# Redirect Helpers
# ============================================================

def frontend_redirect(
    path: str,
    *,
    error: str | None = None,
) -> RedirectResponse:
    """
    Redirect the browser to the configured frontend.

    Args:
        path: Frontend route.
        error: Optional safe error identifier.

    Returns:
        RedirectResponse:
            HTTP 303 redirect to the frontend.
    """

    url = f"{FRONTEND_URL}{path}"

    if error:
        url = f"{url}?{urlencode({'error': error})}"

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
# Database Transaction Helper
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

    Transaction handling:
        - The linking service stages database changes.
        - The transaction helper commits successful changes.
        - Any exception triggers a rollback.
        - The caller executes this function in a threadpool.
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

    Args:
        provider: Selected OAuth provider.
        oauth_service: Injected OAuth flow service.

    Returns:
        RedirectResponse:
            HTTP 302 redirect to the provider authorization endpoint.

    Security:
        - Rejects unsupported providers.
        - Generates a state-bound browser cookie.
        - Uses HttpOnly and SameSite cookie protections.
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
    Process a Google or Microsoft OIDC callback.

    Args:
        provider: Provider returning the authorization response.
        request: Incoming HTTP request.
        db: Synchronous SQLAlchemy session.
        oauth_service: Injected OAuth flow service.
        code: Authorization code returned by the provider.
        returned_state: OAuth state returned by the provider.
        error: Optional provider authentication error.

    Returns:
        RedirectResponse:
            HTTP 303 redirect to the dashboard on success,
            or the login page on failure.

    Security:
        - Validates provider and callback parameters.
        - Requires a state-specific browser-binding cookie.
        - Delegates OAuth transaction validation to OAuthFlowService.
        - Resolves database identities in a worker thread.
        - Creates application sessions only after database success.
        - Revokes partially created sessions on failure.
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
        social_user, _expected_nonce = (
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

    # --------------------------------------------------------
    # 6. Resolve Social Identity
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