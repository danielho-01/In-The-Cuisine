# backend/app/routers/auth.py

"""
Authentication router for In The Cuisine.

Responsibilities:
    - Customer registration
    - Password authentication
    - Current user retrieval
    - Refresh-token endpoint
    - Logout endpoint

Session management is delegated to AuthSessionService.

Redis connection management belongs to app.core.redis.
Cryptographic operations belong to app.core.security.
"""
import logging
import os
from typing import Annotated

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from redis.exceptions import RedisError
from sqlalchemy.exc import (
    IntegrityError,
    SQLAlchemyError,
)
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.core.rate_limit import check_rate_limit
from app.core.redis import redis_client
from app.core.roles import UserRole
from app.core.security import (
    hash_password,
    hash_token,
    verify_password,
)
from app.database import get_db
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    LoginResponse,
    UserRegister,
)
from app.schemas.user import UserResponse
from app.services.auth_session import (
    AuthSessionService,
    InvalidRefreshTokenError,
    SessionCreationError,
    SessionStorageError,
)

# ============================================================
# Logging
# ============================================================

logger = logging.getLogger(__name__)


# ============================================================
# Router
# ============================================================

router = APIRouter(
    prefix="/auth",
    tags=["Auth"],
)


# ============================================================
# Configuration
# ============================================================

COOKIE_SECURE = (
    os.getenv("COOKIE_SECURE", "false").lower() == "true"
)


# ============================================================
# Shared authentication session service
# ============================================================

auth_session_service = AuthSessionService(
    redis_client=redis_client,
    cookie_secure=COOKIE_SECURE,
    cookie_samesite="lax",
    cookie_path="/",
    access_cookie=False,
)


# ============================================================
# Refresh-session lookup
# ============================================================

def get_refresh_session_user_id(
    raw_refresh_token: str,
) -> int:
    """
    Resolve the user ID associated with a refresh token.

    This function reads the existing Redis session record.

    The AuthSessionService performs the final atomic validation
    during rotation or revocation.
    """

    if not raw_refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token missing",
        )

    token_hash = hash_token(raw_refresh_token)

    session_key = f"refresh_token:{token_hash}"

    try:
        session_data = redis_client.hgetall(
            session_key
        )

    except RedisError as exc:
        logger.exception(
            "Unable to read refresh session"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from exc

    if not session_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    if session_data.get("revoked") != "false":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token revoked",
        )

    if not session_data.get("family_id"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh session",
        )

    try:
        user_id = int(
            session_data["user_id"]
        )

    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh session",
        ) from exc

    if user_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh session",
        )

    return user_id


# ============================================================
# Register
# ============================================================

@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    data: UserRegister,
    db: Annotated[
    Session,
    Depends(get_db),
]
):
    """
    Register a new customer account.
    """

    email = str(data.email).strip().lower()

    existing_user = (
        db.query(User)
        .filter(
            User.email == email
        )
        .first()
    )

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    user = User(
        name=data.name,
        email=email,
        phone_number=data.phone_number,
        hashed_password=hash_password(
            data.password
        ),
        role=UserRole.CUSTOMER,
    )

    try:
        db.add(user)

        db.commit()

        db.refresh(user)

    except IntegrityError as exc:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Registration conflicts with existing data",
        ) from exc

    except SQLAlchemyError as exc:
        db.rollback()

        logger.exception(
            "Database error during registration"
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to register user",
        ) from exc

    return user


# ============================================================
# Login
# ============================================================

@router.post(
    "/login",
    response_model=LoginResponse,
)
def login(
    data: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
):
    """
    Authenticate a customer using email and password.

    On success:
        - Issue an access JWT.
        - Create a Redis-backed refresh session.
        - Set the HttpOnly refresh cookie.
        - Return the existing LoginResponse structure.
    """

    email = str(data.email).strip().lower()

    # --------------------------------------------------------
    # 1. Rate limiting
    # --------------------------------------------------------

    check_rate_limit(
        request=request,
        identifier=email,
    )

    # --------------------------------------------------------
    # 2. Retrieve active user
    # --------------------------------------------------------

    user = (
        db.query(User)
        .filter(
            User.email == email,
            User.deleted_at.is_(None),
        )
        .first()
    )

    if not user or not user.hashed_password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # --------------------------------------------------------
    # 3. Verify password
    # --------------------------------------------------------

    if not verify_password(
        data.password,
        user.hashed_password,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # --------------------------------------------------------
    # 4. Establish application session
    # --------------------------------------------------------

    try:
        session = auth_session_service.issue_user_session(
            user_id=user.id,
        )

    except (
        SessionCreationError,
        SessionStorageError,
    ) as exc:
        logger.exception(
            "Unable to establish login session"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from exc

    # --------------------------------------------------------
    # 5. Attach authentication cookies
    # --------------------------------------------------------

    auth_session_service.attach_session_cookies(
        response,
        session,
    )

    # --------------------------------------------------------
    # 6. Return existing login response
    # --------------------------------------------------------

    return {
        "message": "Login successful",
        "access_token": session.access_token,
        "token_type": "bearer",
        "user": user,
    }


# ============================================================
# Current User
# ============================================================

@router.get(
    "/me",
    response_model=UserResponse,
)
def get_me(
    current_user: Annotated[
        User,
        Depends(get_current_user),
    ],
):
    """
    Return the currently authenticated user.
    """

    return current_user


# ============================================================
# Refresh Token
# ============================================================

@router.post("/refresh")
def refresh_token(
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    refresh_token: str | None = Cookie(
        default=None,
        alias="refresh_token",
    ),
):
    """
    Rotate the refresh token atomically.

    The old token becomes invalid immediately after rotation.

    The replacement token retains the existing token family.
    """

    # --------------------------------------------------------
    # 1. Validate cookie
    # --------------------------------------------------------

    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token missing",
        )

    # --------------------------------------------------------
    # 2. Resolve user from Redis session
    # --------------------------------------------------------

    user_id = get_refresh_session_user_id(
        refresh_token
    )

    # --------------------------------------------------------
    # 3. Verify user still exists and is active
    # --------------------------------------------------------

    user = (
        db.query(User)
        .filter(
            User.id == user_id,
            User.deleted_at.is_(None),
        )
        .first()
    )

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User no longer active",
        )

    # --------------------------------------------------------
    # 4. Atomically rotate refresh token
    # --------------------------------------------------------

    try:
        session = auth_session_service.rotate_refresh_token(
            raw_refresh_token=refresh_token,
            user_id=user.id,
        )

    except InvalidRefreshTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        ) from exc

    except SessionCreationError as exc:
        logger.exception(
            "Unable to generate replacement refresh session"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from exc

    except SessionStorageError as exc:
        logger.exception(
            "Unable to rotate refresh token"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        ) from exc

    # --------------------------------------------------------
    # 5. Attach rotated refresh cookie
    # --------------------------------------------------------

    auth_session_service.attach_session_cookies(
        response,
        session,
    )

    # --------------------------------------------------------
    # 6. Return replacement access token
    # --------------------------------------------------------

    return {
        "access_token": session.access_token,
        "token_type": "bearer",
    }


# ============================================================
# Logout
# ============================================================

@router.post("/logout")
def logout(
    response: Response,
    refresh_token: str | None = Cookie(
        default=None,
        alias="refresh_token",
    ),
):
    """
    Log out the current browser session.

    Revokes the refresh token and clears authentication cookies.

    Missing or previously revoked refresh tokens are treated
    as already logged out.
    """

    # --------------------------------------------------------
    # 1. Revoke existing refresh session
    # --------------------------------------------------------

    if refresh_token:

        try:
            user_id = get_refresh_session_user_id(
                refresh_token
            )

        except HTTPException as exc:
            if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                user_id = None
            else:
                raise

        if user_id is not None:

            try:
                auth_session_service.revoke_refresh_token(
                    raw_refresh_token=refresh_token,
                    user_id=user_id,
                )

            except SessionStorageError as exc:
                logger.exception(
                    "Unable to revoke refresh session"
                )

                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication service unavailable",
                ) from exc

    # --------------------------------------------------------
    # 2. Clear authentication cookies
    # --------------------------------------------------------

    auth_session_service.clear_session_cookies(
        response,
    )

    # --------------------------------------------------------
    # 3. Return logout response
    # --------------------------------------------------------

    return {
        "message": "Logged out successfully"
    }