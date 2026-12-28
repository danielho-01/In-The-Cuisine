# backend/app/core/security.py

"""
Core security utilities for In The Cuisine.

Responsibilities:
    - Password hashing and verification.
    - JWT access-token generation.
    - Cryptographically secure refresh-token generation.
    - Refresh-token hashing.

This module does not:
    - Manage Redis sessions.
    - Store refresh tokens.
    - Handle HTTP authentication endpoints.
    - Implement social authentication.
    - Import auth_session.py.

Session management belongs in:
    app/services/auth_session.py
"""

import os
import secrets
import hashlib

from pathlib import Path

from datetime import (
    datetime,
    timedelta,
    timezone,
)

import jwt

from dotenv import load_dotenv

from passlib.context import CryptContext


# ============================================================
# Environment configuration
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(
    BASE_DIR / ".env"
)


# ============================================================
# Password hashing
# ============================================================

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
)


def hash_password(password: str) -> str:
    """
    Hash a plaintext password using BCrypt.
    """

    return pwd_context.hash(password)


def verify_password(
    plain_password: str,
    hashed_password: str,
) -> bool:
    """
    Verify a plaintext password against its stored hash.
    """

    return pwd_context.verify(
        plain_password,
        hashed_password,
    )


# ============================================================
# JWT configuration
# ============================================================

SECRET_KEY = os.environ["JWT_SECRET_KEY"]

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 30

REFRESH_TOKEN_EXPIRE_DAYS = 7


# ============================================================
# Access-token generation
# ============================================================

def create_access_token(
    user_id: int,
) -> str:
    """
    Generate a signed JWT access token.

    The subject claim contains the application user ID.
    """

    expires_at = (
        datetime.now(timezone.utc)
        + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )
    )

    payload = {
        "sub": str(user_id),
        "exp": expires_at,
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM,
    )


# ============================================================
# Refresh-token generation
# ============================================================

def generate_refresh_token() -> tuple[str, str]:
    """
    Generate a cryptographically secure refresh token.

    Returns:
        raw_token:
            Sent to the browser in an HttpOnly cookie.

        token_hash:
            SHA-256 hash stored in Redis.

    Never store the raw refresh token in Redis.
    """

    raw_token = secrets.token_urlsafe(64)

    token_hash = hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()

    return raw_token, token_hash


# ============================================================
# Refresh-token hashing
# ============================================================

def hash_token(
    raw_token: str,
) -> str:
    """
    Hash an existing refresh token.

    Used during:
        - Refresh-token validation.
        - Token rotation.
        - Logout and revocation.
    """

    return hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()