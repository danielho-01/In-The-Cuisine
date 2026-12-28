# backend/app/services/auth_session.py

"""
Shared Redis-backed authentication session service.

Used by:
    - Password authentication
    - Google authentication
    - Microsoft authentication

Redis schema:

    Key:
        refresh_token:{sha256_hash}

    Fields:
        user_id
        family_id
        revoked

Responsibilities:
    - Issue application sessions.
    - Generate JWT access tokens.
    - Persist refresh-token hashes.
    - Validate refresh-token sessions.
    - Rotate refresh tokens atomically.
    - Revoke refresh tokens.
    - Manage authentication cookies.

This service does not authenticate passwords or OIDC identities.
"""

import logging
import uuid

from dataclasses import dataclass
from typing import Literal

from fastapi import Response

from redis import Redis
from redis.exceptions import RedisError

from app.core.security import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    REFRESH_TOKEN_EXPIRE_DAYS,
    create_access_token,
    generate_refresh_token,
    hash_token,
)


logger = logging.getLogger(__name__)


# ============================================================
# Configuration
# ============================================================

ACCESS_TOKEN_MAX_AGE = ACCESS_TOKEN_EXPIRE_MINUTES * 60

REFRESH_TOKEN_MAX_AGE = (
    REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60
)

SameSite = Literal["lax", "strict", "none"]


# ============================================================
# Exceptions
# ============================================================

class SessionError(Exception):
    """Base exception for authentication-session failures."""


class SessionCreationError(SessionError):
    """Raised when an application session cannot be created."""


class InvalidRefreshTokenError(SessionError):
    """Raised when a refresh token is invalid or expired."""


class SessionStorageError(SessionError):
    """Raised when Redis session storage is unavailable."""


# ============================================================
# Session data structures
# ============================================================

@dataclass(frozen=True)
class SessionCookie:
    name: str
    value: str
    max_age: int
    httponly: bool
    secure: bool
    samesite: SameSite
    path: str


@dataclass(frozen=True)
class UserSession:
    access_token: str
    refresh_token: str
    refresh_token_hash: str
    family_id: str
    cookies: tuple[SessionCookie, ...]


@dataclass(frozen=True)
class RefreshSession:
    user_id: int
    family_id: str
    revoked: bool


# ============================================================
# Redis key helpers
# ============================================================

def refresh_token_key(
    token_hash: str,
) -> str:

    return f"refresh_token:{token_hash}"


# ============================================================
# Atomic Redis scripts
# ============================================================

CREATE_REFRESH_SCRIPT = """
local key = KEYS[1]

local user_id = ARGV[1]
local family_id = ARGV[2]
local ttl = tonumber(ARGV[3])

if not ttl or ttl <= 0 then
    return 0
end

if redis.call("EXISTS", key) == 1 then
    return 0
end

redis.call("HSET", key, "user_id", user_id)
redis.call("HSET", key, "family_id", family_id)
redis.call("HSET", key, "revoked", "false")

redis.call("EXPIRE", key, ttl)

return 1
"""


ROTATE_REFRESH_SCRIPT = """
local old_key = KEYS[1]
local new_key = KEYS[2]

local expected_user_id = ARGV[1]
local ttl = tonumber(ARGV[2])

local user_id = redis.call("HGET", old_key, "user_id")

if not user_id or user_id ~= expected_user_id then
    return 0
end

local family_id = redis.call("HGET", old_key, "family_id")

if not family_id then
    return 0
end

local revoked = redis.call("HGET", old_key, "revoked")

if revoked ~= "false" then
    return 0
end

if not ttl or ttl <= 0 then
    return 0
end

if redis.call("EXISTS", new_key) == 1 then
    return 0
end

redis.call("HSET", new_key, "user_id", user_id)
redis.call("HSET", new_key, "family_id", family_id)
redis.call("HSET", new_key, "revoked", "false")

redis.call("EXPIRE", new_key, ttl)

redis.call("DEL", old_key)

return family_id
"""


REVOKE_REFRESH_SCRIPT = """
local key = KEYS[1]

local user_id = redis.call("HGET", key, "user_id")

if not user_id then
    return 0
end

if user_id ~= ARGV[1] then
    return 0
end

return redis.call("DEL", key)
"""


# ============================================================
# Authentication session service
# ============================================================

class AuthSessionService:
    """
    Shared authentication-session manager.

    Uses an injected Redis client so authentication routers
    and rate limiting share the same Redis configuration.
    """

    def __init__(
        self,
        redis_client: Redis,
        *,
        cookie_secure: bool = True,
        cookie_samesite: SameSite = "lax",
        cookie_path: str = "/",
        access_cookie: bool = False,
    ) -> None:

        if cookie_samesite == "none" and not cookie_secure:
            raise ValueError(
                "SameSite=None requires secure cookies"
            )

        if not cookie_path.startswith("/"):
            raise ValueError(
                "Cookie path must start with '/'"
            )

        self.redis = redis_client
        self.cookie_secure = cookie_secure
        self.cookie_samesite = cookie_samesite
        self.cookie_path = cookie_path
        self.access_cookie = access_cookie

    # --------------------------------------------------------
    # Validate user ID
    # --------------------------------------------------------

    @staticmethod
    def _validate_user_id(
        user_id: int,
    ) -> int:

        if (
            isinstance(user_id, bool)
            or not isinstance(user_id, int)
            or user_id <= 0
        ):
            raise ValueError(
                "user_id must be a positive integer"
            )

        return user_id

    # --------------------------------------------------------
    # Execute Redis Lua script
    # --------------------------------------------------------

    def _eval(
        self,
        script: str,
        keys: list[str],
        args: list[str | int],
    ):

        try:
            return self.redis.eval(
                script,
                len(keys),
                *keys,
                *args,
            )

        except RedisError as exc:

            logger.exception(
                "Redis authentication-session operation failed"
            )

            raise SessionStorageError(
                "Session storage unavailable"
            ) from exc

    # --------------------------------------------------------
    # Build session cookies
    # --------------------------------------------------------

    def _build_cookies(
        self,
        access_token: str,
        refresh_token: str,
    ) -> tuple[SessionCookie, ...]:

        cookies = [
            SessionCookie(
                name="refresh_token",
                value=refresh_token,
                max_age=REFRESH_TOKEN_MAX_AGE,
                httponly=True,
                secure=self.cookie_secure,
                samesite=self.cookie_samesite,
                path=self.cookie_path,
            )
        ]

        if self.access_cookie:

            cookies.append(
                SessionCookie(
                    name="access_token",
                    value=access_token,
                    max_age=ACCESS_TOKEN_MAX_AGE,
                    httponly=True,
                    secure=self.cookie_secure,
                    samesite=self.cookie_samesite,
                    path=self.cookie_path,
                )
            )

        return tuple(cookies)

    # --------------------------------------------------------
    # Retrieve refresh session
    # --------------------------------------------------------

    def get_refresh_session(
        self,
        raw_refresh_token: str,
    ) -> RefreshSession:
        """
        Retrieve and validate an existing Redis refresh session.
        """

        if (
            not isinstance(raw_refresh_token, str)
            or not raw_refresh_token
        ):
            raise InvalidRefreshTokenError(
                "Refresh token missing"
            )

        token_hash = hash_token(
            raw_refresh_token
        )

        key = refresh_token_key(
            token_hash
        )

        try:
            session_data = self.redis.hgetall(
                key
            )

        except RedisError as exc:

            logger.exception(
                "Unable to retrieve refresh session"
            )

            raise SessionStorageError(
                "Session storage unavailable"
            ) from exc

        if not session_data:
            raise InvalidRefreshTokenError(
                "Invalid or expired refresh token"
            )

        try:
            user_id = int(
                session_data["user_id"]
            )

            family_id = session_data["family_id"]

            revoked = session_data["revoked"]

        except (KeyError, TypeError, ValueError) as exc:

            raise InvalidRefreshTokenError(
                "Malformed refresh session"
            ) from exc

        if user_id <= 0:
            raise InvalidRefreshTokenError(
                "Invalid refresh session user"
            )

        if not isinstance(family_id, str) or not family_id:
            raise InvalidRefreshTokenError(
                "Invalid refresh-token family"
            )

        if revoked != "false":
            raise InvalidRefreshTokenError(
                "Refresh token revoked"
            )

        return RefreshSession(
            user_id=user_id,
            family_id=family_id,
            revoked=False,
        )

    # --------------------------------------------------------
    # Issue application session
    # --------------------------------------------------------

    def issue_user_session(
        self,
        *,
        user_id: int,
    ) -> UserSession:

        user_id = self._validate_user_id(
            user_id
        )

        try:
            access_token = create_access_token(
                user_id=user_id,
            )

            raw_refresh_token, token_hash = (
                generate_refresh_token()
            )

            family_id = str(
                uuid.uuid4()
            )

        except Exception as exc:

            logger.exception(
                "Authentication token generation failed"
            )

            raise SessionCreationError(
                "Unable to generate authentication session"
            ) from exc

        result = self._eval(
            CREATE_REFRESH_SCRIPT,
            [
                refresh_token_key(
                    token_hash
                )
            ],
            [
                str(user_id),
                family_id,
                REFRESH_TOKEN_MAX_AGE,
            ],
        )

        if result != 1:
            raise SessionCreationError(
                "Unable to persist refresh token"
            )

        return UserSession(
            access_token=access_token,
            refresh_token=raw_refresh_token,
            refresh_token_hash=token_hash,
            family_id=family_id,
            cookies=self._build_cookies(
                access_token,
                raw_refresh_token,
            ),
        )

    # --------------------------------------------------------
    # Rotate refresh token
    # --------------------------------------------------------

    def rotate_refresh_token(
        self,
        *,
        raw_refresh_token: str,
        user_id: int,
    ) -> UserSession:

        user_id = self._validate_user_id(
            user_id
        )

        if (
            not isinstance(raw_refresh_token, str)
            or not raw_refresh_token
        ):
            raise InvalidRefreshTokenError(
                "Refresh token missing"
            )

        old_key = refresh_token_key(
            hash_token(raw_refresh_token)
        )

        try:
            access_token = create_access_token(
                user_id=user_id,
            )

            new_refresh_token, new_token_hash = (
                generate_refresh_token()
            )

        except Exception as exc:

            logger.exception(
                "Refresh token generation failed"
            )

            raise SessionCreationError(
                "Unable to generate replacement session"
            ) from exc

        result = self._eval(
            ROTATE_REFRESH_SCRIPT,
            [
                old_key,
                refresh_token_key(
                    new_token_hash
                ),
            ],
            [
                str(user_id),
                REFRESH_TOKEN_MAX_AGE,
            ],
        )

        if not result:
            raise InvalidRefreshTokenError(
                "Invalid or consumed refresh token"
            )

        family_id = (
            result.decode("utf-8")
            if isinstance(result, bytes)
            else str(result)
        )

        return UserSession(
            access_token=access_token,
            refresh_token=new_refresh_token,
            refresh_token_hash=new_token_hash,
            family_id=family_id,
            cookies=self._build_cookies(
                access_token,
                new_refresh_token,
            ),
        )

    # --------------------------------------------------------
    # Revoke refresh token
    # --------------------------------------------------------

    def revoke_refresh_token(
        self,
        *,
        raw_refresh_token: str,
        user_id: int,
    ) -> bool:

        user_id = self._validate_user_id(
            user_id
        )

        if (
            not isinstance(raw_refresh_token, str)
            or not raw_refresh_token
        ):
            return False

        key = refresh_token_key(
            hash_token(raw_refresh_token)
        )

        result = self._eval(
            REVOKE_REFRESH_SCRIPT,
            [key],
            [str(user_id)],
        )

        return result == 1

    # --------------------------------------------------------
    # Attach authentication cookies
    # --------------------------------------------------------

    def attach_session_cookies(
        self,
        response: Response,
        session: UserSession,
    ) -> None:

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
    # Clear authentication cookies
    # --------------------------------------------------------

    def clear_session_cookies(
        self,
        response: Response,
    ) -> None:

        for name in (
            "refresh_token",
            "access_token",
        ):

            response.delete_cookie(
                key=name,
                path=self.cookie_path,
                secure=self.cookie_secure,
                httponly=True,
                samesite=self.cookie_samesite,
            )