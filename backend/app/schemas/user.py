from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
)


class UserUpdate(BaseModel):
    name: str | None = None
    email: EmailStr | None = None
    role: int | None = None


class UserResponse(BaseModel):
    id: int
    name: str
    email: EmailStr
    role: int
    created_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )