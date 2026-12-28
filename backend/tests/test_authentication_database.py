### On locally hosted PostgreSQL,
### Create database: "in_the_cuisine_test" 
### username: "postgres"
### password: "password"
### In .env:
###   TEST_DATABASE_URL=postgresql+psycopg2://postgres:[YOUR_PASSWORD]@localhost:5432/in_the_cuisine_test


from datetime import (
    datetime,
    timezone,
)

import pytest

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.security import create_access_token
from app.models.user import User

from tests.conftest import (
    integration_engine,
    integration_db,
    integration_client,
)


TEST_PASSWORD = "TestPassword123!"


def register_user(
    client,
    email="customer@example.com",
):
    return client.post(
        "/auth/register",
        json={
            "name": "Test Customer",
            "email": email,
            "phone_number": "+442083661177",
            "password": TEST_PASSWORD,
            "confirm_password": TEST_PASSWORD,
        },
    )


# -----------------------------------------------------
# Test 1: PostgreSQL email uniqueness
# -----------------------------------------------------

def test_postgresql_email_uniqueness(
    integration_db,
):

    user = User(
        name="Customer One",
        email="customer1@example.com",
        hashed_password="test-hash",
        role=0,
    )

    integration_db.add(user)
    integration_db.flush()

    # Use raw SQL to bypass EmailType normalization.
    # This checks the PostgreSQL unique index itself.
    with pytest.raises(IntegrityError):

        with integration_db.begin_nested():

            integration_db.execute(
                text("""
                    INSERT INTO users (
                        name,
                        email,
                        hashed_password,
                        role
                    )
                    VALUES (
                        'Customer Two',
                        'CUSTOMER1@EXAMPLE.COM',
                        'test-hash',
                        0
                    )
                """)
            )


# -----------------------------------------------------
# Test 2: Duplicate registration
# -----------------------------------------------------

def test_duplicate_registration(
    integration_client,
):

    first_response = register_user(
        integration_client,
        "duplicate@example.com",
    )

    assert first_response.status_code == 201

    second_response = register_user(
        integration_client,
        "DUPLICATE@EXAMPLE.COM",
    )

    assert second_response.status_code == 409


# -----------------------------------------------------
# Test 3: Deleted user cannot log in
# -----------------------------------------------------

def test_deleted_user_cannot_login(
    integration_client,
    integration_db,
    bypass_login_rate_limit,
):

    response = register_user(
        integration_client,
        "deleted-login@example.com",
    )

    assert response.status_code == 201

    user = (
        integration_db.query(User)
        .filter(
            User.email == "deleted-login@example.com"
        )
        .first()
    )

    assert user is not None

    user.deleted_at = datetime.now(
        timezone.utc
    )

    integration_db.flush()

    login_response = integration_client.post(
        "/auth/login",
        json={
            "email": "deleted-login@example.com",
            "password": TEST_PASSWORD,
        },
    )

    assert login_response.status_code == 401


# -----------------------------------------------------
# Test 4: Deleted user cannot access /auth/me
# -----------------------------------------------------

def test_deleted_user_cannot_access_me(
    integration_client,
    integration_db,
):

    response = register_user(
        integration_client,
        "deleted-profile@example.com",
    )

    assert response.status_code == 201

    user = (
        integration_db.query(User)
        .filter(
            User.email == "deleted-profile@example.com"
        )
        .first()
    )

    assert user is not None

    token = create_access_token(
        user_id=user.id
    )

    # Confirm access works before deletion.
    active_response = integration_client.get(
        "/auth/me",
        headers={
            "Authorization": f"Bearer {token}"
        },
    )

    assert active_response.status_code == 200

    user.deleted_at = datetime.now(
        timezone.utc
    )

    integration_db.flush()

    deleted_response = integration_client.get(
        "/auth/me",
        headers={
            "Authorization": f"Bearer {token}"
        },
    )

    assert deleted_response.status_code == 401