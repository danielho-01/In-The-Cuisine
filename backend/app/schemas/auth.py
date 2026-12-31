import re

import phonenumbers
from pydantic import (
    BaseModel,
    EmailStr,
    Field,
    field_validator,
    model_validator,
)

from app.schemas.user import UserResponse


class RegisterRequest(BaseModel):
    name: str
    email: EmailStr
    password: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    message: str
    access_token: str
    token_type: str
    user: UserResponse


class UserRegister(BaseModel):
    name: str = Field(
        min_length=2,
        max_length=100,
    )
    email: EmailStr
    phone_number: str
    password: str
    confirm_password: str


    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2:
            raise ValueError(
                "Name must contain at least 2 characters"
            )
        return value


    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return str(value).strip().lower()


    @field_validator("phone_number")
    @classmethod
    def validate_phone_number(cls, value: str) -> str:
        try:
            parsed_number = phonenumbers.parse(
                value,
                "GB",
            )
            if not phonenumbers.is_valid_number(
                parsed_number
            ):
                raise ValueError(
                    "Invalid UK phone number"
                )
            if not phonenumbers.is_valid_number_for_region(
                parsed_number,
                "GB",
            ):
                raise ValueError(
                    "Phone number must be a UK number"
                )
            return phonenumbers.format_number(
                parsed_number,
                phonenumbers.PhoneNumberFormat.E164,
            )
        except phonenumbers.NumberParseException:
            raise ValueError(
                "Invalid UK phone number"
            ) from None


    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if len(value) < 12:
            raise ValueError(
                "Password must contain at least 12 characters"
            )
        if len(value.encode("utf-8")) > 72:
            raise ValueError(
                "Password exceeds bcrypt's 72-byte limit"
            )
        if not re.search(r"[A-Z]", value):
            raise ValueError(
                "Password must contain an uppercase letter"
            )
        if not re.search(r"[a-z]", value):
            raise ValueError(
                "Password must contain a lowercase letter"
            )
        if not re.search(r"\d", value):
            raise ValueError(
                "Password must contain a number"
            )
        if not re.search(r"[^A-Za-z0-9]", value):
            raise ValueError(
                "Password must contain a special character"
            )
        return value


    @model_validator(mode="after")
    def validate_password_confirmation(self):

        if self.password != self.confirm_password:
            raise ValueError(
                "Passwords do not match"
            )
        return self