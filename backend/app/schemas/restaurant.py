from datetime import datetime

from pydantic import BaseModel


class RestaurantCreate(BaseModel):
    name: str
    description: str | None = None
    address: str
    phone_number: str
    cuisine_type: str


class RestaurantUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    address: str | None = None
    phone_number: str | None = None
    cuisine_type: str | None = None


class RestaurantResponse(BaseModel):
    id: int
    name: str
    description: str | None
    address: str
    phone_number: str
    cuisine_type: str
    created_at: datetime

    model_config = {
        "from_attributes": True
    }