# backend/app/core/dependencies.py

"""
FastAPI authentication dependencies.

Provides:
    - HTTP Bearer token extraction.
    - JWT access-token validation.
    - Authenticated user retrieval.
    - Soft-deleted account rejection.

Security:
    - Missing or invalid credentials return HTTP 401.
    - JWT signatures and expiration are verified.
    - Required JWT claims are enforced.
    - Invalid user identifiers are rejected.
    - Soft-deleted accounts cannot authenticate.

Database:
    Uses synchronous SQLAlchemy sessions through get_db.
"""

from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from jwt.exceptions import InvalidTokenError
from sqlalchemy.orm import Session

from app.core.security import ALGORITHM, SECRET_KEY
from app.database import get_db
from app.models.user import User

# ============================================================
# HTTP Bearer Authentication
# ============================================================

bearer_scheme = HTTPBearer(
    auto_error=False,
)


# ============================================================
# Current Authenticated User
# ============================================================

def get_current_user(
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_scheme),
    ],
    db: Annotated[
        Session,
        Depends(get_db),
    ],
) -> User:
    """
    Retrieve the authenticated user from a JWT access token.

    Args:
        credentials:
            HTTP Bearer credentials extracted from the
            Authorization request header.

        db:
            Synchronous SQLAlchemy database session.

    Returns:
        User:
            The authenticated, non-deleted user.

    Raises:
        HTTPException:
            HTTP 401 if:
                - Authorization credentials are missing.
                - The JWT signature is invalid.
                - The JWT has expired.
                - Required JWT claims are missing.
                - The subject is not a positive integer.
                - The user does not exist.
                - The user has been soft-deleted.

    Security:
        - JWT signatures are verified using the configured secret.
        - Only the configured signing algorithm is accepted.
        - Subject and expiration claims are required.
        - Deleted users are excluded from database queries.
        - Authentication failures return a consistent error.
    """

    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token",
        headers={
            "WWW-Authenticate": "Bearer",
        },
    )

    # --------------------------------------------------------
    # 1. Require HTTP Bearer credentials
    # --------------------------------------------------------

    if credentials is None:
        raise credentials_exception

    # --------------------------------------------------------
    # 2. Decode and validate JWT
    # --------------------------------------------------------

    try:
        payload = jwt.decode(
            credentials.credentials,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={
                "require": [
                    "sub",
                    "exp",
                ],
            },
        )

        user_id = int(
            payload["sub"]
        )

        if user_id <= 0:
            raise ValueError(
                "Invalid user ID"
            )

    except (
        InvalidTokenError,
        ValueError,
        TypeError,
        KeyError,
    ):

        raise credentials_exception

    # --------------------------------------------------------
    # 3. Retrieve active user
    # --------------------------------------------------------

    user = (
        db.query(User)
        .filter(
            User.id == user_id,
            User.deleted_at.is_(None),
        )
        .first()
    )

    # --------------------------------------------------------
    # 4. Reject unavailable accounts
    # --------------------------------------------------------

    if user is None:
        raise credentials_exception

    return user