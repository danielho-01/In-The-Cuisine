from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.main import app
from app.database import get_db
from app.core.roles import UserRole
from app.core.security import verify_password


# --------------------------------------------------
# Test data
# --------------------------------------------------

VALID_PASSWORD = "SecurePassword123!"

VALID_REGISTRATION = {
    "name": "Another Customer",
    "email": "customer@example.com",
    "phone_number": "+442083661177",
    "password": "SecurePassword123!",
    "confirm_password": "SecurePassword123!",
}

# --------------------------------------------------
# Fixtures
# --------------------------------------------------

@pytest.fixture
def mock_db():
    """
    Create a mocked database session.

    By default, no existing user is found.
    """

    db = MagicMock()

    db.query.return_value.filter.return_value.first.return_value = None

    def simulate_refresh(user):
        """
        Simulate database-generated fields.
        """

        user.id = 3
        user.created_at = datetime.now(timezone.utc)

    db.refresh.side_effect = simulate_refresh

    return db


@pytest.fixture
def client(mock_db):
    """
    Override the application's database dependency.

    No real PostgreSQL database is modified.
    """

    def override_get_db():
        yield mock_db

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as test_client:
            yield test_client

    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)


# --------------------------------------------------
# Helper functions
# --------------------------------------------------

def register(client, data=None):

    if data is None:
        data = VALID_REGISTRATION

    return client.post(
        "/auth/register",
        json=data,
    )


def get_created_user(mock_db):

    mock_db.add.assert_called_once()

    return mock_db.add.call_args.args[0]


# --------------------------------------------------
# Test 1: Successful registration
# --------------------------------------------------

def test_register_customer_success(
    client,
    mock_db,
):

    response = client.post(
        "/auth/register",
        json=VALID_REGISTRATION,
    )

    assert response.status_code == 201

    data = response.json()

    assert data["id"] == 3
    assert data["name"] == VALID_REGISTRATION["name"]
    assert data["email"] == VALID_REGISTRATION["email"]
    assert data["phone_number"] == VALID_REGISTRATION["phone_number"]

    user = get_created_user(mock_db)

    assert user.role == UserRole.CUSTOMER

    mock_db.commit.assert_called_once()


# --------------------------------------------------
# Test 2: Password is securely hashed
# --------------------------------------------------

def test_register_hashes_password(
    client,
    mock_db,
):

    response = register(client)

    assert response.status_code == 201

    user = get_created_user(mock_db)

    assert user.hashed_password is not None

    assert user.hashed_password != VALID_PASSWORD

    assert verify_password(
        VALID_PASSWORD,
        user.hashed_password,
    )


# --------------------------------------------------
# Test 3: Sensitive fields are excluded
# --------------------------------------------------

def test_register_response_excludes_credentials(
    client,
):

    response = register(client)

    assert response.status_code == 201

    data = response.json()

    assert "password" not in data

    assert "confirm_password" not in data

    assert "hashed_password" not in data


# --------------------------------------------------
# Test 4: Invalid name
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_name",
    [
        "",
        "A",
        " ",
    ],
)
def test_register_invalid_name(
    client,
    mock_db,
    invalid_name,
):

    payload = {
        **VALID_REGISTRATION,
        "name": invalid_name,
    }

    response = register(client, payload)

    assert response.status_code == 422

    mock_db.add.assert_not_called()


# --------------------------------------------------
# Test 5: Invalid email
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_email",
    [
        "",
        "invalid-email",
        "craig@",
        "@example.com",
    ],
)
def test_register_invalid_email(
    client,
    mock_db,
    invalid_email,
):

    payload = {
        **VALID_REGISTRATION,
        "email": invalid_email,
    }

    response = register(client, payload)

    assert response.status_code == 422

    mock_db.add.assert_not_called()


# --------------------------------------------------
# Test 6: Invalid UK phone number
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_phone",
    [
        "",
        "123",
        "abcdefg",
        "+12001230101",
    ],
)
def test_register_invalid_phone(
    client,
    mock_db,
    invalid_phone,
):

    payload = {
        **VALID_REGISTRATION,
        "phone_number": invalid_phone,
    }

    response = register(client, payload)

    assert response.status_code == 422

    mock_db.add.assert_not_called()


# --------------------------------------------------
# Test 7: Weak passwords
# --------------------------------------------------

@pytest.mark.parametrize(
    "weak_password",
    [
        "Short1!",
        "lowercase123!",
        "UPPERCASE123!",
        "NoNumbersHere!",
        "NoSpecial12345",
    ],
)
def test_register_weak_password(
    client,
    mock_db,
    weak_password,
):

    payload = {
        **VALID_REGISTRATION,
        "password": weak_password,
        "confirm_password": weak_password,
    }

    response = register(client, payload)

    assert response.status_code == 422

    mock_db.add.assert_not_called()


# --------------------------------------------------
# Test 8: Password confirmation mismatch
# --------------------------------------------------

def test_register_password_confirmation_mismatch(
    client,
    mock_db,
):

    payload = {
        **VALID_REGISTRATION,
        "confirm_password": "DifferentPassword123!",
    }

    response = register(client, payload)

    assert response.status_code == 422

    mock_db.add.assert_not_called()


# --------------------------------------------------
# Test 9: Duplicate email
# --------------------------------------------------

def test_register_duplicate_email(
    client,
    mock_db,
):

    existing_user = MagicMock()

    existing_user.id = 1
    existing_user.email = "craig@example.com"

    mock_db.query.return_value.filter.return_value.first.return_value = (
        existing_user
    )

    response = register(client)

    assert response.status_code == 409

    assert response.json()["detail"] == (
        "Email already registered"
    )

    mock_db.add.assert_not_called()


# --------------------------------------------------
# Test 10: Email normalization
# --------------------------------------------------

def test_register_normalizes_email(
    client,
    mock_db,
):

    payload = {
        **VALID_REGISTRATION,
        "email": "CRAIG@EXAMPLE.COM",
    }

    response = register(client, payload)

    assert response.status_code == 201

    user = get_created_user(mock_db)

    assert user.email == "craig@example.com"


# --------------------------------------------------
# Test 11: PostgreSQL integrity conflict
# --------------------------------------------------

def test_register_database_integrity_error(
    client,
    mock_db,
):

    mock_db.commit.side_effect = IntegrityError(
        statement="INSERT INTO users",
        params={},
        orig=Exception("Unique constraint violation"),
    )

    response = register(client)

    assert response.status_code == 409

    mock_db.rollback.assert_called_once()


# --------------------------------------------------
# Test 12: Unexpected database error
# --------------------------------------------------

def test_register_database_failure(
    client,
    mock_db,
):

    mock_db.commit.side_effect = SQLAlchemyError(
        "Database operation failed"
    )

    response = register(client)

    assert response.status_code == 500

    mock_db.rollback.assert_called_once()


# --------------------------------------------------
# Test 13: Required registration fields
# --------------------------------------------------

@pytest.mark.parametrize(
    "missing_field",
    [
        "name",
        "email",
        "phone_number",
        "password",
        "confirm_password",
    ],
)
def test_register_missing_required_field(
    client,
    mock_db,
    missing_field,
):

    payload = VALID_REGISTRATION.copy()

    payload.pop(missing_field)

    response = register(client, payload)

    assert response.status_code == 422

    mock_db.add.assert_not_called()