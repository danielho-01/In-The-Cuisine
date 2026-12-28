# backend/app/routers/social_auth.py

"""
Social authentication router for In The Cuisine.

Supports:
    - Google OpenID Connect
    - Microsoft Entra ID
    - Authorization Code Flow with PKCE
    - OAuth state and nonce validation
    - Social identity resolution and linking
    - Redis-backed application sessions
    - Secure authentication cookies
    - Frontend redirects

Application session management is delegated to AuthSessionService.
"""

import logging
import os

from typing import Annotated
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

from sqlalchemy.exc import (
    IntegrityError,
    SQLAlchemyError,
)

from sqlalchemy.ext.asyncio import AsyncSession

from starlette.concurrency import run_in_threadpool

from app.database import get_db

from app.core.redis import redis_client

from app.services.auth_session import (
    AuthSessionService,
    SessionCreationError,
    SessionStorageError,
)

from app.services.social_auth.base import (
    SocialProviderName,
    AuthenticationError,
    generate_login_values,
    validate_callback_state,
)

from app.services.social_auth.providers import (
    GoogleOIDCProvider,
    MicrosoftEntraOIDCProvider,
    BaseOIDCProvider,
)

from app.services.social_auth.linking import (
    authenticate_social_identity,
    SocialAccountConflictError,
)


logger = logging.getLogger(__name__)


# ============================================================
# Router
# ============================================================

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

OAUTH_COOKIE_MAX_AGE = 300

OAUTH_COOKIE_SECURE = (
    os.getenv(
        "OAUTH_COOKIE_SECURE",
        "true",
    ).lower() == "true"
)

OAUTH_COOKIE_SAMESITE = "lax"

OAUTH_COOKIE_PATH = "/"


# ============================================================
# Shared authentication session service
# ============================================================

auth_session_service = AuthSessionService(
    redis_client=redis_client,
    cookie_secure=OAUTH_COOKIE_SECURE,
)


# ============================================================
# Provider dependency
# ============================================================

def get_social_provider(
    provider: SocialProviderName,
) -> BaseOIDCProvider:

    if provider == "google":
        return GoogleOIDCProvider()

    if provider == "microsoft":
        return MicrosoftEntraOIDCProvider()

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Unsupported social authentication provider",
    )


# ============================================================
# OIDC cookie helpers
# ============================================================

def oauth_cookie_names(
    provider: SocialProviderName,
) -> tuple[str, str, str]:

    return (
        f"oauth_state_{provider}",
        f"oauth_nonce_{provider}",
        f"oauth_verifier_{provider}",
    )


def clear_oauth_cookies(
    response: RedirectResponse,
    provider: SocialProviderName,
) -> None:

    for cookie_name in oauth_cookie_names(provider):

        response.delete_cookie(
            key=cookie_name,
            path=OAUTH_COOKIE_PATH,
            httponly=True,
            secure=OAUTH_COOKIE_SECURE,
            samesite=OAUTH_COOKIE_SAMESITE,
        )


# ============================================================
# Frontend redirect helpers
# ============================================================

def frontend_redirect(
    path: str,
    *,
    error: str | None = None,
) -> RedirectResponse:

    url = f"{FRONTEND_URL}{path}"

    if error:
        url = (
            f"{url}?"
            f"{urlencode({'error': error})}"
        )

    return RedirectResponse(
        url=url,
        status_code=status.HTTP_303_SEE_OTHER,
    )


def error_redirect(
    provider: SocialProviderName,
    error_code: str,
) -> RedirectResponse:

    response = frontend_redirect(
        "/login",
        error=error_code,
    )

    clear_oauth_cookies(
        response,
        provider,
    )

    return response


# ============================================================
# Initiate OIDC login
# ============================================================

@router.get(
    "/{provider}/login",
    summary="Initiate OIDC login redirect",
)
async def social_login_redirect(
    provider: SocialProviderName,
    social_provider: Annotated[
        BaseOIDCProvider,
        Depends(get_social_provider),
    ],
) -> RedirectResponse:

    state, nonce, code_verifier = generate_login_values()

    try:

        authorization_url = (
            await social_provider.get_authorization_url(
                state=state,
                nonce=nonce,
                code_verifier=code_verifier,
            )
        )

    except Exception:

        logger.exception(
            "Failed to generate OIDC authorization URL"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Social authentication is unavailable",
        )

    response = RedirectResponse(
        url=authorization_url,
        status_code=status.HTTP_303_SEE_OTHER,
    )

    state_cookie, nonce_cookie, verifier_cookie = (
        oauth_cookie_names(provider)
    )

    cookie_settings = {
        "max_age": OAUTH_COOKIE_MAX_AGE,
        "httponly": True,
        "secure": OAUTH_COOKIE_SECURE,
        "samesite": OAUTH_COOKIE_SAMESITE,
        "path": OAUTH_COOKIE_PATH,
    }

    response.set_cookie(
        key=state_cookie,
        value=state,
        **cookie_settings,
    )

    response.set_cookie(
        key=nonce_cookie,
        value=nonce,
        **cookie_settings,
    )

    response.set_cookie(
        key=verifier_cookie,
        value=code_verifier,
        **cookie_settings,
    )

    return response


# ============================================================
# OIDC callback
# ============================================================

@router.get(
    "/{provider}/callback",
    summary="Handle OIDC provider callback",
)
async def social_login_callback(
    provider: SocialProviderName,
    request: Request,
    db: Annotated[
        AsyncSession,
        Depends(get_db),
    ],
    social_provider: Annotated[
        BaseOIDCProvider,
        Depends(get_social_provider),
    ],
    code: str | None = Query(
        default=None,
    ),
    returned_state: str | None = Query(
        default=None,
        alias="state",
    ),
    error: str | None = Query(
        default=None,
    ),
) -> RedirectResponse:

    # --------------------------------------------------------
    # 1. Retrieve OIDC transaction cookies
    # --------------------------------------------------------

    state_cookie, nonce_cookie, verifier_cookie = (
        oauth_cookie_names(provider)
    )

    stored_state = request.cookies.get(
        state_cookie
    )

    stored_nonce = request.cookies.get(
        nonce_cookie
    )

    stored_verifier = request.cookies.get(
        verifier_cookie
    )

    if (
        not stored_state
        or not stored_nonce
        or not stored_verifier
    ):

        return error_redirect(
            provider,
            "expired_session",
        )

    # --------------------------------------------------------
    # 2. Validate callback state
    # --------------------------------------------------------

    if not returned_state:

        return error_redirect(
            provider,
            "missing_state",
        )

    try:

        validate_callback_state(
            expected_state=stored_state,
            returned_state=returned_state,
        )

    except AuthenticationError:

        logger.warning(
            "OIDC callback state validation failed"
        )

        return error_redirect(
            provider,
            "state_mismatch",
        )

    # --------------------------------------------------------
    # 3. Handle provider errors
    # --------------------------------------------------------

    if error:

        mapped_error = (
            "access_denied"
            if error == "access_denied"
            else "provider_error"
        )

        return error_redirect(
            provider,
            mapped_error,
        )

    if not code:

        return error_redirect(
            provider,
            "missing_code",
        )

    # --------------------------------------------------------
    # 4. Exchange authorization code
    # --------------------------------------------------------

    try:

        token_response = (
            await social_provider.exchange_code_for_tokens(
                code=code,
                code_verifier=stored_verifier,
            )
        )

    except AuthenticationError:

        logger.warning(
            "OIDC authorization code exchange failed"
        )

        return error_redirect(
            provider,
            "token_exchange_failed",
        )

    # --------------------------------------------------------
    # 5. Validate ID token response
    # --------------------------------------------------------

    id_token = token_response.get(
        "id_token"
    )

    if (
        not isinstance(id_token, str)
        or not id_token
    ):

        logger.warning(
            "OIDC token response missing ID token"
        )

        return error_redirect(
            provider,
            "invalid_token_response",
        )

    # --------------------------------------------------------
    # 6. Verify ID token
    # --------------------------------------------------------

    try:

        claims = (
            await social_provider.verify_id_token(
                id_token=id_token,
                nonce=stored_nonce,
            )
        )

    except AuthenticationError:

        logger.warning(
            "OIDC ID token verification failed"
        )

        return error_redirect(
            provider,
            "token_verification_failed",
        )

    # --------------------------------------------------------
    # 7. Resolve social identity and commit database changes
    # --------------------------------------------------------

    try:

        customer_name = (
            claims.email.split("@", 1)[0]
            if claims.email
            else "Customer"
        )

        user = await authenticate_social_identity(
            db,
            provider=provider,
            claims=claims,
            customer_name=customer_name,
        )

        await db.flush()

        # Capture ID before commit to avoid expired ORM attributes.
        user_id = int(user.id)

        await db.commit()

    except SocialAccountConflictError:

        await db.rollback()

        return error_redirect(
            provider,
            "account_conflict",
        )

    except IntegrityError:

        await db.rollback()

        logger.warning(
            "Database integrity conflict during social authentication"
        )

        return error_redirect(
            provider,
            "database_conflict",
        )

    except SQLAlchemyError:

        await db.rollback()

        logger.exception(
            "Database error during social authentication"
        )

        return error_redirect(
            provider,
            "database_error",
        )

    except AuthenticationError:

        await db.rollback()

        return error_redirect(
            provider,
            "authentication_failed",
        )

    # --------------------------------------------------------
    # 8. Establish Redis-backed application session
    # --------------------------------------------------------

    try:

        session = await run_in_threadpool(
            auth_session_service.issue_user_session,
            user_id=user_id,
        )

    except (
        SessionCreationError,
        SessionStorageError,
    ):

        logger.exception(
            "Failed to establish social authentication session"
        )

        return error_redirect(
            provider,
            "session_creation_failed",
        )

    # --------------------------------------------------------
    # 9. Redirect to frontend
    # --------------------------------------------------------

    response = frontend_redirect(
        "/dashboard",
    )

    # --------------------------------------------------------
    # 10. Attach application authentication cookies
    # --------------------------------------------------------

    auth_session_service.attach_session_cookies(
        response,
        session,
    )

    # --------------------------------------------------------
    # 11. Remove temporary OIDC cookies
    # --------------------------------------------------------

    clear_oauth_cookies(
        response,
        provider,
    )

    return response