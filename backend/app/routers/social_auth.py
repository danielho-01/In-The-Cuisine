# backend\app\routers\social_auth.py
from datetime import datetime, timezone
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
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

router = APIRouter(prefix="/auth/social", tags=["Social Authentication"])


def get_social_provider(provider: SocialProviderName) -> BaseOIDCProvider:
    """Dependency factory resolving the concrete OIDC provider."""
    if provider == "google":
        return GoogleOIDCProvider()
    elif provider == "microsoft":
        return MicrosoftEntraOIDCProvider()
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Unsupported social authentication provider",
    )


@router.get("/{provider}/login", summary="Initiate OIDC login redirect")
async def social_login_redirect(
    provider: SocialProviderName,
    request: Request,
    social_provider: Annotated[BaseOIDCProvider, Depends(get_social_provider)],
) -> RedirectResponse:
    """
    Generate login state, nonce, and PKCE verifier, store them in secure
    HTTP-only cookies directly on the redirect response, and redirect the user.
    """
    state, nonce, code_verifier = generate_login_values()

    try:
        auth_url = await social_provider.get_authorization_url(
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to generate authorization URL",
        ) from exc

    # Construct RedirectResponse directly so cookies attach reliably
    redirect_response = RedirectResponse(
        url=auth_url,
        status_code=status.HTTP_303_SEE_OTHER,
    )

    cookie_expiry = 300  # 5 minutes
    cookie_params = {
        "max_age": cookie_expiry,
        "httponly": True,
        "secure": True,
        "samesite": "lax",
    }

    redirect_response.set_cookie(key=f"oauth_state_{provider}", value=state, **cookie_params)
    redirect_response.set_cookie(key=f"oauth_nonce_{provider}", value=nonce, **cookie_params)
    redirect_response.set_cookie(key=f"oauth_verifier_{provider}", value=code_verifier, **cookie_params)

    return redirect_response


@router.get("/{provider}/callback", summary="Handle OIDC provider callback")
async def social_login_callback(
    provider: SocialProviderName,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    social_provider: Annotated[BaseOIDCProvider, Depends(get_social_provider)],
    code: str | None = Query(default=None),
    returned_state: str | None = Query(default=None, alias="state"),
    error: str | None = Query(default=None),
) -> RedirectResponse:
    """
    Handle provider callback: validate parameters and cookies, exchange code,
    verify ID token, resolve user account, and establish application session.
    """
    def error_redirect(err_code: str) -> RedirectResponse:
        """Helper to clear temporary cookies and redirect with error status."""
        resp = RedirectResponse(url=f"/login?error={err_code}", status_code=status.HTTP_303_SEE_OTHER)
        for name in (f"oauth_state_{provider}", f"oauth_nonce_{provider}", f"oauth_verifier_{provider}"):
            resp.delete_cookie(key=name, httponly=True, secure=True, samesite="lax")
        return resp

    # 1. Handle provider-reported errors (e.g. access_denied)
    if error:
        return error_redirect(error)

    if not code or not returned_state:
        return error_redirect("missing_parameters")

    # 2. Retrieve temporary cookies dynamically via request.cookies
    stored_state = request.cookies.get(f"oauth_state_{provider}")
    stored_nonce = request.cookies.get(f"oauth_nonce_{provider}")
    stored_verifier = request.cookies.get(f"oauth_verifier_{provider}")

    if not stored_state or not stored_nonce or not stored_verifier:
        return error_redirect("expired_session")

    # 3. Validate CSRF state
    try:
        validate_callback_state(expected_state=stored_state, returned_state=returned_state)
    except AuthenticationError:
        return error_redirect("state_mismatch")

    # 4. Exchange authorization code for tokens
    try:
        token_response = await social_provider.exchange_code_for_tokens(
            code=code,
            code_verifier=stored_verifier,
        )
    except AuthenticationError:
        return error_redirect("token_exchange_failed")

    # 5. Verify ID token cryptography and claims
    try:
        claims = await social_provider.verify_id_token(
            id_token=token_response["id_token"],
            nonce=stored_nonce,
        )
    except AuthenticationError:
        return error_redirect("token_verification_failed")

    # 6. Authenticate or stage customer account via linking service
    try:
        user = await authenticate_social_identity(
            db,
            provider=provider,
            claims=claims,
            customer_name=claims.email.split("@")[0] if claims.email else "Customer",
        )
        await db.commit()
    except SocialAccountConflictError:
        await db.rollback()
        return error_redirect("account_conflict")
    except AuthenticationError:
        await db.rollback()
        return error_redirect("authentication_failed")

    # 7. Establish application session using existing project auth mechanism
    # (Uncomment and plug in your project's token/session issuer function here)
    # access_token = create_user_access_token(user.id)
    # refresh_token = create_refresh_token(user.id)

    redirect_response = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)

    # redirect_response.set_cookie(key="access_token", value=access_token, httponly=True, secure=True, samesite="lax")
    # redirect_response.set_cookie(key="refresh_token", value=refresh_token, httponly=True, secure=True, samesite="lax")

    # 8. Clean up temporary OIDC cookies on success
    for name in (f"oauth_state_{provider}", f"oauth_nonce_{provider}", f"oauth_verifier_{provider}"):
        redirect_response.delete_cookie(key=name, httponly=True, secure=True, samesite="lax")

    return redirect_response