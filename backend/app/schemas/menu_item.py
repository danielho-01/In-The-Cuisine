from decimal import Decimal
from pydantic import BaseModel


class MenuItemBase(BaseModel):
    name: str
    description: str | None = None
    food_type: str
    price: Decimal
    image_url: str | None = None
    is_available: bool = True


class MenuItemCreate(MenuItemBase):
    restaurant_id: int


class MenuItemUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    food_type: str | None = None
    price: Decimal | None = None
    image_url: str | None = None
    is_available: bool | None = None


class MenuItemResponse(MenuItemBase):
    id: int
    restaurant_id: int

    class Config:
        from_attributes = True


class MenuItemDietaryRequirementsUpdate(
    BaseModel,
):
    dietary_requirement_ids: list[int]
