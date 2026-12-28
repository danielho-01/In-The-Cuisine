# backend\app\services\auth_session.py
"""Shared Redis session management for In The Cuisine.

Redis hash key: refresh_token:{sha256(raw_token)}
Fields: user_id, family_id, revoked (string 'false').
All Redis mutations use atomic Lua scripts. Inject the SAME Redis client
used by the existing authentication endpoints.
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
ACCESS_TOKEN_MAX_AGE = ACCESS_TOKEN_EXPIRE_MINUTES * 60
REFRESH_TOKEN_MAX_AGE = REFRESH_TOKEN_EXPIRE_DAYS * 86400
SameSite = Literal["lax", "strict", "none"]


class SessionError(Exception):
    """Base class for session failures."""


class SessionCreationError(SessionError):
    """Session could not be issued."""


class InvalidRefreshTokenError(SessionError):
    """Refresh token is missing, expired, revoked or already rotated."""


class SessionStorageError(SessionError):
    """Redis session store is unavailable."""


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


def refresh_token_key(token_hash: str) -> str:
    return f"refresh_token:{token_hash}"


# Redis executes each script atomically, including TTL assignment.
CREATE_SCRIPT = """
local key = KEYS[1]
local ttl = tonumber(ARGV[3])
if not ttl or ttl <= 0 or redis.call('EXISTS', key) == 1 then
    return 0
end
redis.call('HSET', key, 'user_id', ARGV[1])
redis.call('HSET', key, 'family_id', ARGV[2])
redis.call('HSET', key, 'revoked', 'false')
redis.call('EXPIRE', key, ttl)
return 1
"""

# Matches the previously shared auth.py rotation convention.
# The old token is consumed, and the new token retains the same family.
ROTATE_SCRIPT = """
local old_key = KEYS[1]
local new_key = KEYS[2]
local expected_user_id = ARGV[1]
local ttl = tonumber(ARGV[2])
local user_id = redis.call('HGET', old_key, 'user_id')
if not user_id or user_id ~= expected_user_id then return 0 end
local family_id = redis.call('HGET', old_key, 'family_id')
if not family_id then return 0 end
if redis.call('HGET', old_key, 'revoked') ~= 'false' then return 0 end
if not ttl or ttl <= 0 or redis.call('EXISTS', new_key) == 1 then return 0 end
redis.call('HSET', new_key, 'user_id', user_id)
redis.call('HSET', new_key, 'family_id', family_id)
redis.call('HSET', new_key, 'revoked', 'false')
redis.call('EXPIRE', new_key, ttl)
redis.call('DEL', old_key)
return family_id
"""

# Validate and consume a refresh token only if it belongs to this user.
REVOKE_SCRIPT = """
local key = KEYS[1]
local user_id = redis.call('HGET', key, 'user_id')
if not user_id or user_id ~= ARGV[1] then return 0 end
return redis.call('DEL', key)
"""


class AuthSessionService:
    """Session operations, independent of HTTP routers and SQLAlchemy."""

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
            raise ValueError("SameSite=None requires Secure cookies")
        if not cookie_path.startswith("/"):
            raise ValueError("Cookie path must start with /")
        self.redis = redis_client
        self.cookie_secure = cookie_secure
        self.cookie_samesite = cookie_samesite
        self.cookie_path = cookie_path
        # Existing password login returns access JWT in JSON and uses
        # an HttpOnly refresh cookie. Enable access_cookie only if
        # your backend is configured to authenticate access cookies.
        self.access_cookie = access_cookie

    @staticmethod
    def _user_id(user_id: int) -> int:
        if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
            raise ValueError("user_id must be a positive integer")
        return user_id

    def _eval(self, script: str, keys: list[str], args: list[str | int]):
        try:
            return self.redis.eval(script, len(keys), *keys, *args)
        except RedisError as exc:
            logger.exception("Redis authentication session operation failed")
            raise SessionStorageError("Session storage unavailable") from exc

    def _cookies(self, access: str, refresh: str) -> tuple[SessionCookie, ...]:
        cookies = [
            SessionCookie(
                name="refresh_token",
                value=refresh,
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
                    value=access,
                    max_age=ACCESS_TOKEN_MAX_AGE,
                    httponly=True,
                    secure=self.cookie_secure,
                    samesite=self.cookie_samesite,
                    path=self.cookie_path,
                )
            )
        return tuple(cookies)

    def issue_user_session(self, *, user_id: int) -> UserSession:
        """Issue access JWT and persist hashed refresh token atomically."""
        user_id = self._user_id(user_id)
        try:
            access = create_access_token(user_id=user_id)
            refresh, token_hash = generate_refresh_token()
            family_id = str(uuid.uuid4())
        except Exception as exc:
            logger.exception("Authentication token generation failed")
            raise SessionCreationError("Unable to generate session") from exc
        result = self._eval(
            CREATE_SCRIPT,
            [refresh_token_key(token_hash)],
            [str(user_id), family_id, REFRESH_TOKEN_MAX_AGE],
        )
        if result != 1:
            raise SessionCreationError("Unable to persist refresh token")
        return UserSession(
            access_token=access,
            refresh_token=refresh,
            refresh_token_hash=token_hash,
            family_id=family_id,
            cookies=self._cookies(access, refresh),
        )

    def rotate_refresh_token(self, *, raw_refresh_token: str, user_id: int) -> UserSession:
        """Atomically consume old token and issue replacement in same family.

        The caller must establish the expected user_id independently, e.g.
        from an authenticated principal or trusted token lookup.
        Never accept an arbitrary client-provided user_id as authorization.
        """
        user_id = self._user_id(user_id)
        if not isinstance(raw_refresh_token, str) or not raw_refresh_token:
            raise InvalidRefreshTokenError("Missing refresh token")
        old_key = refresh_token_key(hash_token(raw_refresh_token))
        try:
            access = create_access_token(user_id=user_id)
            new_refresh, new_hash = generate_refresh_token()
        except Exception as exc:
            logger.exception("Refresh token generation failed")
            raise SessionCreationError("Unable to generate session") from exc
        result = self._eval(
            ROTATE_SCRIPT,
            [old_key, refresh_token_key(new_hash)],
            [str(user_id), REFRESH_TOKEN_MAX_AGE],
        )
        if not result:
            raise InvalidRefreshTokenError("Invalid or consumed refresh token")
        family_id = result.decode("utf-8") if isinstance(result, bytes) else str(result)
        return UserSession(
            access_token=access,
            refresh_token=new_refresh,
            refresh_token_hash=new_hash,
            family_id=family_id,
            cookies=self._cookies(access, new_refresh),
        )

    def revoke_refresh_token(self, *, raw_refresh_token: str, user_id: int) -> bool:
        """Revoke one refresh token, checking its user_id first."""
        user_id = self._user_id(user_id)
        if not isinstance(raw_refresh_token, str) or not raw_refresh_token:
            return False
        result = self._eval(
            REVOKE_SCRIPT,
            [refresh_token_key(hash_token(raw_refresh_token))],
            [str(user_id)],
        )
        return result == 1

    def attach_session_cookies(self, response: Response, session: UserSession) -> None:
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

    def clear_session_cookies(self, response: Response) -> None:
        for name in ("refresh_token", "access_token"):
            response.delete_cookie(
                key=name,
                path=self.cookie_path,
                secure=self.cookie_secure,
                httponly=True,
                samesite=self.cookie_samesite,
            )
