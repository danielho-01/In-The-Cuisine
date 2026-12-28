# backend/app/routers/social_auth.py

"""
Social authentication router for In The Cuisine.

Supports:
- Google OpenID Connect & Microsoft Entra ID
- Authorization Code Flow with PKCE & OIDC Nonce
- Redis-backed atomic transaction state management
- State-specific browser-binding cookie security
- Secure account linking & session issuance
"""

import logging
import os
import re
from typing import Annotated, Optional
from urllib.parse import urlencode

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    status,
)
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app.database import get_db
from app.core.redis import async_redis_client
from app.services.auth_session import (
    AuthSessionService,
    SessionCreationError,
    SessionStorageError,
)
from app.services.social_auth.oauth_flow import (
    OAuthFlowService,
    OAuthFlowError,
    InvalidOAuthStateError,
    MissingAuthorizationCodeError,
    ProviderMismatchError,
)
from app.services.social_auth.linking import (
    authenticate_social_identity,
    SocialAccountConflictError,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/auth/social",
    tags=["Social Authentication"],
)

# ============================================================
# Configuration & Validation Patterns
# ============================================================

FRONTEND_URL = os.getenv(
    "FRONTEND_URL",
    "http://localhost:5173",
).rstrip("/")

OAUTH_CALLBACK_BASE_URL = os.getenv(
    "OAUTH_CALLBACK_BASE_URL",
    "http://localhost:8000/auth/social/callback",
).rstrip("/")

SUPPORTED_PROVIDERS = {"google", "microsoft"}
STATE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

OAUTH_COOKIE_SECURE = (
    os.getenv("OAUTH_COOKIE_SECURE", "true").lower() == "true"
)
OAUTH_COOKIE_SAMESITE = "lax"
OAUTH_COOKIE_PATH = "/auth/social"

# Shared session service
auth_session_service = AuthSessionService(
    redis_client=async_redis_client,
    cookie_secure=OAUTH_COOKIE_SECURE,
)

def get_oauth_flow_service() -> OAuthFlowService:
    return OAuthFlowService(redis_client=async_redis_client)


# ============================================================
# Helper Functions
# ============================================================

def frontend_redirect(path: str, *, error: Optional[str] = None) -> RedirectResponse:
    url = f"{FRONTEND_URL}{path}"
    if error:
        url = f"{url}?{urlencode({'error': error})}"
    return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)


def clear_browser_binding_cookie(response: RedirectResponse, state: str) -> None:
    response.delete_cookie(
        key=f"oauth_browser_{state}",
        path=OAUTH_COOKIE_PATH,
        httponly=True,
        secure=OAUTH_COOKIE_SECURE,
        samesite=OAUTH_COOKIE_SAMESITE,
    )


# ============================================================
# 1. Initiate OIDC Login Endpoint
# ============================================================

@router.get("/login/{provider}", summary="Initiate OIDC login redirect")
async def initiate_social_login(
    provider: str,
    oauth_service: OAuthFlowService = Depends(get_oauth_flow_service),
) -> RedirectResponse:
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
        logger.exception("Failed to generate OIDC authorization endpoint data.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Social authentication is currently unavailable.",
        )

    state = flow_data["state"]
    browser_secret = flow_data["browser_secret"]

    redirect_response = RedirectResponse(
        url=flow_data["auth_url"],
        status_code=status.HTTP_302_FOUND,
    )

    # Set state-bound browser cookie to prevent session swapping / login CSRF
    redirect_response.set_cookie(
        key=f"oauth_browser_{state}",
        value=browser_secret,
        httponly=True,
        secure=OAUTH_COOKIE_SECURE,
        samesite=OAUTH_COOKIE_SAMESITE,
        max_age=600,
        path=OAUTH_COOKIE_PATH,
    )

    return redirect_response


# ============================================================
# 2. OIDC Callback Endpoint
# ============================================================

@router.get("/callback/{provider}", summary="Handle OIDC provider callback")
async def social_login_callback(
    provider: str,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    code: Optional[str] = Query(default=None),
    returned_state: Optional[str] = Query(default=None, alias="state"),
    error: Optional[str] = Query(default=None),
    oauth_service: OAuthFlowService = Depends(get_oauth_flow_service),
) -> RedirectResponse:
    if provider not in SUPPORTED_PROVIDERS:
        res = frontend_redirect("/login", error="unsupported_provider")
        if returned_state and STATE_PATTERN.fullmatch(returned_state):
            clear_browser_binding_cookie(res, returned_state)
        return res

    # If provider returns an error, invalidate Redis transaction and clear cookie
    if error:
        if returned_state and STATE_PATTERN.fullmatch(returned_state):
            await async_redis_client.delete(f"oauth_txn:{returned_state}")
        mapped_error = "access_denied" if error == "access_denied" else "provider_error"
        res = frontend_redirect("/login", error=mapped_error)
        if returned_state and STATE_PATTERN.fullmatch(returned_state):
            clear_browser_binding_cookie(res, returned_state)
        return res

    if not code or not returned_state:
        res = frontend_redirect("/login", error="invalid_callback_parameters")
        if returned_state and STATE_PATTERN.fullmatch(returned_state):
            clear_browser_binding_cookie(res, returned_state)
        return res

    # Validate state format before using it in cookie names or Redis keys
    if not STATE_PATTERN.fullmatch(returned_state):
        return frontend_redirect("/login", error="invalid_state")

    # 1. Retrieve state-specific browser secret cookie
    cookie_name = f"oauth_browser_{returned_state}"
    browser_secret = request.cookies.get(cookie_name)

    if not browser_secret:
        logger.warning("Missing browser-binding cookie during social callback.")
        res = frontend_redirect("/login", error="expired_session")
        clear_browser_binding_cookie(res, returned_state)
        return res

    redirect_uri = f"{OAUTH_CALLBACK_BASE_URL}/{provider}"

    # 2. Validate transaction, consume atomically (GETDEL), and verify claims
    try:
        social_user, _expected_nonce = await oauth_service.handle_provider_callback(
            provider_name=provider,
            code=code,
            state=returned_state,
            redirect_uri=redirect_uri,
            browser_secret=browser_secret,
        )
    except (
        OAuthFlowError,
        InvalidOAuthStateError,
        MissingAuthorizationCodeError,
        ProviderMismatchError,
    ):
        logger.warning("OAuth flow validation or token exchange failed", exc_info=True)
        res = frontend_redirect("/login", error="authentication_failed")
        clear_browser_binding_cookie(res, returned_state)
        return res
    except Exception:
        logger.exception("Unexpected error during social callback handling")
        res = frontend_redirect("/login", error="server_error")
        clear_browser_binding_cookie(res, returned_state)
        return res

    # 3. Resolve social identity and securely link accounts
    try:
        customer_name = (
            social_user.email.split("@", 1)[0]
            if social_user.email
            else "Customer"
        )

        user = await authenticate_social_identity(
            db,
            provider=provider,
            claims=social_user,
            customer_name=customer_name,
        )

        res_flush = db.flush()
        if hasattr(res_flush, "__await__"):
            await res_flush

        user_id = int(user.id)

        res_commit = db.commit()
        if hasattr(res_commit, "__await__"):
            await res_commit

    except (SocialAccountConflictError, ValueError):
        res_rb = db.rollback()
        if hasattr(res_rb, "__await__"):
            await res_rb
        res = frontend_redirect("/login", error="account_conflict")
        clear_browser_binding_cookie(res, returned_state)
        return res
    except IntegrityError:
        res_rb = db.rollback()
        if hasattr(res_rb, "__await__"):
            await res_rb
        logger.warning("Database integrity conflict during social authentication linking.")
        res = frontend_redirect("/login", error="database_conflict")
        clear_browser_binding_cookie(res, returned_state)
        return res
    except SQLAlchemyError:
        res_rb = db.rollback()
        if hasattr(res_rb, "__await__"):
            await res_rb
        logger.exception("Database error during social authentication.")
        res = frontend_redirect("/login", error="database_error")
        clear_browser_binding_cookie(res, returned_state)
        return res

    # 4. Establish Redis-backed application session with distinct exception handlers
    try:
        session = await run_in_threadpool(
            auth_session_service.issue_user_session,
            user_id=user_id,
        )

        response = frontend_redirect("/dashboard")
        auth_session_service.attach_session_cookies(response, session)
        clear_browser_binding_cookie(response, returned_state)
        return response

    except (SessionCreationError, SessionStorageError):
        logger.exception("Expected session creation or storage failure.")
        res = frontend_redirect("/login", error="session_creation_failed")
        clear_browser_binding_cookie(res, returned_state)
        return res
    except Exception:
        logger.exception("Unexpected social authentication session failure.")
        res = frontend_redirect("/login", error="server_error")
        clear_browser_binding_cookie(res, returned_state)
        return res