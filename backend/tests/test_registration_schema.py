import pytest

from pydantic import ValidationError

from app.schemas.auth import UserRegister


VALID_PASSWORD = "SecurePassword123!"

VALID_DATA = {
    "name": "Steve Smith",
    "email": "steve@example.com",
    "phone_number": "+442083661177",
    "password": VALID_PASSWORD,
    "confirm_password": VALID_PASSWORD,
}


def test_valid_registration_schema():

    user = UserRegister(**VALID_DATA)

    assert user.name == "Steve Smith"
    assert user.email == "steve@example.com"
    assert user.phone_number == "+442083661177"


def test_invalid_email():

    data = {
        **VALID_DATA,
        "email": "invalid-email",
    }

    with pytest.raises(ValidationError):
        UserRegister(**data)


def test_short_name():

    data = {
        **VALID_DATA,
        "name": "A",
    }

    with pytest.raises(ValidationError):
        UserRegister(**data)


def test_invalid_phone_number():

    data = {
        **VALID_DATA,
        "phone_number": "123",
    }

    with pytest.raises(ValidationError):
        UserRegister(**data)


def test_short_password():

    data = {
        **VALID_DATA,
        "password": "Pass1!",
        "confirm_password": "Pass1!",
    }

    with pytest.raises(ValidationError):
        UserRegister(**data)


def test_password_confirmation_mismatch():

    data = {
        **VALID_DATA,
        "confirm_password": "DifferentPassword123!",
    }

    with pytest.raises(ValidationError):
        UserRegister(**data)


def test_password_requires_special_character():

    data = {
        **VALID_DATA,
        "password": "SecurePassword123",
        "confirm_password": "SecurePassword123",
    }

    with pytest.raises(ValidationError):
        UserRegister(**data)


def test_email_normalization():

    data = {
        **VALID_DATA,
        "email": "STEVE@EXAMPLE.COM",
    }

    user = UserRegister(**data)

    assert user.email == "steve@example.com"