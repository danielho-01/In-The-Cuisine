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

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.database import get_db
from app.core.redis import redis_client, async_redis_client
from app.services.auth_session import AuthSessionService, SessionCreationError, SessionStorageError
from app.services.social_auth.oauth_flow import (
    OAuthFlowService, OAuthFlowError, InvalidOAuthStateError,
    MissingAuthorizationCodeError, ProviderMismatchError,
)
from app.services.social_auth.linking import (
    authenticate_social_identity, SocialAccountConflictError, SocialAccountError,
)
from app.services.social_auth.base import SocialIdentityClaims, SocialProviderName

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth/social", tags=["Social Authentication"])
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173").rstrip("/")
OAUTH_CALLBACK_BASE_URL = os.getenv(
    "OAUTH_CALLBACK_BASE_URL", "http://localhost:8000/auth/social/callback"
).rstrip("/")
SUPPORTED_PROVIDERS = {"google", "microsoft"}
STATE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
OAUTH_COOKIE_SECURE = os.getenv("OAUTH_COOKIE_SECURE", "true").lower() == "true"
OAUTH_COOKIE_SAMESITE = "lax"
OAUTH_COOKIE_PATH = "/auth/social"
auth_session_service = AuthSessionService(
    redis_client=redis_client, cookie_secure=OAUTH_COOKIE_SECURE
)


def get_oauth_flow_service() -> OAuthFlowService:
    return OAuthFlowService(redis_client=async_redis_client)


def frontend_redirect(path: str, *, error: Optional[str] = None) -> RedirectResponse:
    url = f"{FRONTEND_URL}{path}"
    if error:
        url = f"{url}?{urlencode({'error': error})}"
    return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)


def clear_browser_binding_cookie(response: RedirectResponse, state: str) -> None:
    response.delete_cookie(
        key=f"oauth_browser_{state}", path=OAUTH_COOKIE_PATH,
        httponly=True, secure=OAUTH_COOKIE_SECURE, samesite=OAUTH_COOKIE_SAMESITE,
    )


def login_failure(error: str, state: Optional[str] = None) -> RedirectResponse:
    response = frontend_redirect("/login", error=error)
    if state and STATE_PATTERN.fullmatch(state):
        clear_browser_binding_cookie(response, state)
    return response


def resolve_social_user_transaction(
    db: Session, *, provider: SocialProviderName,
    claims: SocialIdentityClaims, customer_name: str,
) -> int:
    """Resolve a social identity and commit, rolling back on failure."""
    try:
        user = authenticate_social_identity(
            db, provider=provider, claims=claims, customer_name=customer_name
        )
        db.flush()
        user_id = int(user.id)
        db.commit()
        return user_id
    except Exception:
        db.rollback()
        raise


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
            provider_name=provider, redirect_uri=redirect_uri,
        )
    except Exception:
        logger.exception("Failed to generate OIDC authorization endpoint data.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Social authentication is currently unavailable.",
        )

    state = flow_data["state"]
    browser_secret = flow_data["browser_secret"]
    response = RedirectResponse(
        url=flow_data["auth_url"], status_code=status.HTTP_302_FOUND,
    )
    response.set_cookie(
        key=f"oauth_browser_{state}", value=browser_secret,
        httponly=True, secure=OAUTH_COOKIE_SECURE,
        samesite=OAUTH_COOKIE_SAMESITE, max_age=600, path=OAUTH_COOKIE_PATH,
    )
    return response


@router.get("/callback/{provider}", summary="Handle OIDC provider callback")
async def social_login_callback(
    provider: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    code: Optional[str] = Query(default=None),
    returned_state: Optional[str] = Query(default=None, alias="state"),
    error: Optional[str] = Query(default=None),
    oauth_service: OAuthFlowService = Depends(get_oauth_flow_service),
) -> RedirectResponse:
    if provider not in SUPPORTED_PROVIDERS:
        return login_failure("unsupported_provider", returned_state)
    if error:
        mapped_error = "access_denied" if error == "access_denied" else "provider_error"
        logger.info("Social authentication provider returned: %s", mapped_error)
        return login_failure(mapped_error, returned_state)
    if not code or not returned_state:
        return login_failure("invalid_callback_parameters", returned_state)
    if not STATE_PATTERN.fullmatch(returned_state):
        return frontend_redirect("/login", error="invalid_state")

    browser_secret = request.cookies.get(f"oauth_browser_{returned_state}")
    if not browser_secret:
        logger.warning("Missing browser-binding cookie during social callback.")
        return login_failure("expired_session", returned_state)

    redirect_uri = f"{OAUTH_CALLBACK_BASE_URL}/{provider}"
    try:
        social_user, _expected_nonce = await oauth_service.handle_provider_callback(
            provider_name=provider,
            code=code,
            state=returned_state,
            redirect_uri=redirect_uri,
            browser_secret=browser_secret,
        )
    except (OAuthFlowError, InvalidOAuthStateError,
            MissingAuthorizationCodeError, ProviderMismatchError) as exc:
        logger.warning("OAuth validation failed: %s", type(exc).__name__)
        return login_failure("authentication_failed", returned_state)
    except Exception:
        logger.exception("Unexpected error during social callback handling.")
        return login_failure("server_error", returned_state)

    try:
        user_id = await run_in_threadpool(
            resolve_social_user_transaction,
            db,
            provider=provider,
            claims=social_user,
            customer_name="Customer",
        )
    except SocialAccountConflictError:
        logger.warning("Social account conflict during authentication.")
        return login_failure("account_conflict", returned_state)
    except SocialAccountError:
        logger.warning("Social account validation failed.")
        return login_failure("account_validation_failed", returned_state)
    except IntegrityError:
        logger.warning("Database integrity conflict during social authentication.")
        return login_failure("database_conflict", returned_state)
    except SQLAlchemyError:
        logger.exception("Database error during social authentication.")
        return login_failure("database_error", returned_state)
    except Exception:
        logger.exception("Unexpected error during social account linking.")
        return login_failure("server_error", returned_state)

    session = None
    try:
        session = await run_in_threadpool(
            auth_session_service.issue_user_session, user_id=user_id,
        )
        response = frontend_redirect("/dashboard")
        auth_session_service.attach_session_cookies(response, session)
        clear_browser_binding_cookie(response, returned_state)
        return response
    except (SessionCreationError, SessionStorageError):
        logger.exception("Session creation or storage failed.")
    except Exception:
        logger.exception("Unexpected social authentication session failure.")

    if session is not None:
        try:
            await run_in_threadpool(
                auth_session_service.revoke_refresh_token,
                raw_refresh_token=session.refresh_token,
                user_id=user_id,
            )
        except Exception:
            logger.exception("Failed to revoke session after authentication failure.")
    return login_failure("session_creation_failed", returned_state)
