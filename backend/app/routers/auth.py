import os
import uuid
import logging

from datetime import timedelta

import redis

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status,
    Request,
    Response,
    Cookie,
)

from sqlalchemy.exc import (
    IntegrityError,
    SQLAlchemyError,
)

from sqlalchemy.orm import Session

from app.core.roles import UserRole
from app.core.rate_limit import check_rate_limit
from app.core.dependencies import get_current_user

from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    generate_refresh_token,
    hash_token,
    REFRESH_TOKEN_EXPIRE_DAYS,
)

from app.database import get_db
from app.models.user import User

from app.schemas.auth import (
    UserRegister,
    LoginRequest,
    LoginResponse,
)

from app.schemas.user import UserResponse


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/auth",
    tags=["Auth"],
)


# -----------------------------------------
# Redis Configuration
# -----------------------------------------

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0",
)

redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=2,
    socket_timeout=2,
)

REFRESH_TOKEN_TTL = (
    REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60
)

COOKIE_SECURE = (
    os.getenv("COOKIE_SECURE", "false").lower()
    == "true"
)


# -----------------------------------------
# Atomic Refresh Token Rotation
# -----------------------------------------

ROTATE_REFRESH_TOKEN_SCRIPT = """
local old_key = KEYS[1]
local new_key = KEYS[2]

local expected_user_id = ARGV[1]
local ttl = tonumber(ARGV[2])

local user_id = redis.call(
    "HGET",
    old_key,
    "user_id"
)

if not user_id then
    return 0
end

if user_id ~= expected_user_id then
    return 0
end

local family_id = redis.call(
    "HGET",
    old_key,
    "family_id"
)

if not family_id then
    return 0
end

if redis.call("EXISTS", new_key) == 1 then
    return 0
end

redis.call(
    "HSET",
    new_key,
    "user_id", user_id,
    "family_id", family_id,
    "revoked", "false"
)

redis.call(
    "EXPIRE",
    new_key,
    ttl
)

redis.call(
    "DEL",
    old_key
)

return 1
"""


# -----------------------------------------
# Cookie Helper
# -----------------------------------------

def set_refresh_cookie(
    response: Response,
    token: str,
) -> None:
    response.set_cookie(
        key="refresh_token",
        value=token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=REFRESH_TOKEN_TTL,
        path="/",
    )


# -----------------------------------------
# Register
# -----------------------------------------

@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    data: UserRegister,
    db: Session = Depends(get_db),
):
    email = str(data.email).strip().lower()

    existing_user = (
        db.query(User)
        .filter(User.email == email)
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

    except IntegrityError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Registration conflicts with existing data",
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to register user",
        )

    db.refresh(user)

    return user


# -----------------------------------------
# Login
# -----------------------------------------

@router.post(
    "/login",
    response_model=LoginResponse,
)
def login(
    data: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    email = str(data.email).strip().lower()

    check_rate_limit(
        request=request,
        identifier=email,
    )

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

    if not verify_password(
        data.password,
        user.hashed_password,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    access_token = create_access_token(
        user.id
    )

    raw_refresh, refresh_hash = (
        generate_refresh_token()
    )

    family_id = str(uuid.uuid4())

    session_key = (
        f"refresh_token:{refresh_hash}"
    )

    try:
        with redis_client.pipeline() as pipe:
            pipe.hset(
                session_key,
                mapping={
                    "user_id": str(user.id),
                    "family_id": family_id,
                    "revoked": "false",
                },
            )

            pipe.expire(
                session_key,
                REFRESH_TOKEN_TTL,
            )

            pipe.execute()

    except redis.RedisError:
        logger.exception(
            "Unable to create refresh session"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        )

    set_refresh_cookie(
        response,
        raw_refresh,
    )

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer",
        "user": user,
    }


# -----------------------------------------
# Current User
# -----------------------------------------

@router.get(
    "/me",
    response_model=UserResponse,
)
def get_me(
    current_user: User = Depends(
        get_current_user
    ),
):
    return current_user


# -----------------------------------------
# Refresh Token
# -----------------------------------------

@router.post("/refresh")
def refresh_token(
    response: Response,
    refresh_token: str | None = Cookie(
        default=None,
        alias="refresh_token",
    ),
    db: Session = Depends(get_db),
):
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token missing",
        )

    token_hash = hash_token(refresh_token)

    session_key = (
        f"refresh_token:{token_hash}"
    )

    try:
        session_data = redis_client.hgetall(
            session_key
        )

    except redis.RedisError:
        logger.exception(
            "Unable to read refresh session"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        )

    if not session_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    try:
        user_id = int(
            session_data["user_id"]
        )

    except (KeyError, TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh session",
        )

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

    new_raw_refresh, new_refresh_hash = (
        generate_refresh_token()
    )

    new_session_key = (
        f"refresh_token:{new_refresh_hash}"
    )

    try:
        rotated = redis_client.eval(
            ROTATE_REFRESH_TOKEN_SCRIPT,
            2,
            session_key,
            new_session_key,
            str(user.id),
            REFRESH_TOKEN_TTL,
        )

    except redis.RedisError:
        logger.exception(
            "Unable to rotate refresh token"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        )

    if int(rotated) != 1:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    new_access_token = create_access_token(
        user.id
    )

    set_refresh_cookie(
        response,
        new_raw_refresh,
    )

    return {
        "access_token": new_access_token,
        "token_type": "bearer",
    }


# -----------------------------------------
# Logout
# -----------------------------------------

@router.post("/logout")
def logout(
    response: Response,
    refresh_token: str | None = Cookie(
        default=None,
        alias="refresh_token",
    ),
):
    if refresh_token:
        token_hash = hash_token(
            refresh_token
        )

        try:
            redis_client.delete(
                f"refresh_token:{token_hash}"
            )

        except redis.RedisError:
            logger.exception(
                "Unable to revoke refresh token"
            )

            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service unavailable",
            )

    response.delete_cookie(
        key="refresh_token",
        path="/",
    )

    return {
        "message": "Logged out successfully"
    }