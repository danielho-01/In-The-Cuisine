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

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db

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

# Shared authentication session service.
# Implement this using your existing password-login token issuance
# and refresh-token persistence logic.
from app.services.auth_session import issue_user_session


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

OAUTH_COOKIE_MAX_AGE = 300

OAUTH_COOKIE_SECURE = (
    os.getenv("OAUTH_COOKIE_SECURE", "true").lower() == "true"
)

OAUTH_COOKIE_SAMESITE = "lax"

OAUTH_COOKIE_PATH = "/"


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
# Cookie helpers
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
            secure=OAUTH_COOKIE_SECURE,
            httponly=True,
            samesite=OAUTH_COOKIE_SAMESITE,
        )


def frontend_redirect(
    path: str,
    *,
    error: str | None = None,
) -> RedirectResponse:

    url = f"{FRONTEND_URL}{path}"

    if error:
        url = f"{url}?{urlencode({'error': error})}"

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
# Initiate social login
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
    code: str | None = Query(default=None),
    returned_state: str | None = Query(
        default=None,
        alias="state",
    ),
    error: str | None = Query(default=None),
) -> RedirectResponse:

    # --------------------------------------------------------
    # 1. Retrieve OIDC transaction cookies
    # --------------------------------------------------------

    state_cookie, nonce_cookie, verifier_cookie = (
        oauth_cookie_names(provider)
    )

    stored_state = request.cookies.get(state_cookie)
    stored_nonce = request.cookies.get(nonce_cookie)
    stored_verifier = request.cookies.get(verifier_cookie)

    # --------------------------------------------------------
    # 2. Validate transaction state before handling the result
    # --------------------------------------------------------

    if not stored_state or not stored_nonce or not stored_verifier:

        return error_redirect(
            provider,
            "expired_session",
        )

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
    # 3. Handle provider-reported errors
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
    # 4. Exchange authorization code for tokens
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
    # 5. Validate ID token presence
    # --------------------------------------------------------

    id_token = token_response.get("id_token")

    if not isinstance(id_token, str) or not id_token:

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

        claims = await social_provider.verify_id_token(
            id_token=id_token,
            nonce=stored_nonce,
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
    # 7. Resolve user and establish application session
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

        # IMPORTANT:
        # issue_user_session must:
        #
        # 1. Create the access JWT.
        # 2. Generate the refresh token.
        # 3. Hash the refresh token.
        # 4. Persist the refresh-token record.
        # 5. Return the tokens and cookie configuration.
        #
        # It must NOT commit the transaction itself.

        session = await issue_user_session(
            db=db,
            user=user,
        )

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
            "Database integrity error during social authentication"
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

        logger.warning(
            "Social authentication failed"
        )

        return error_redirect(
            provider,
            "authentication_failed",
        )

    except Exception:

        await db.rollback()

        logger.exception(
            "Unexpected social authentication failure"
        )

        return error_redirect(
            provider,
            "authentication_unavailable",
        )

    # --------------------------------------------------------
    # 8. Redirect to frontend
    # --------------------------------------------------------

    response = frontend_redirect(
        "/dashboard",
    )

    # --------------------------------------------------------
    # 9. Attach application authentication cookies
    # --------------------------------------------------------

    # The shared session service must return the same cookie
    # names, values, expiration, path, SameSite and Secure
    # settings used by your existing password-login endpoint.

    for cookie in session.cookies:

        response.set_cookie(
            key=cookie.name,
            value=cookie.value,
            max_age=cookie.max_age,
            httponly=cookie.httponly,
            secure=cookie.secure,
            samesite=cookie.samesite,
            path=cookie.path,
        )

    # --------------------------------------------------------
    # 10. Remove temporary OIDC cookies
    # --------------------------------------------------------

    clear_oauth_cookies(
        response,
        provider,
    )

    return response