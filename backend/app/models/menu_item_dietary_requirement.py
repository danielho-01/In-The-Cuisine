from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class MenuItemDietaryRequirement(Base):
    __tablename__ = "menu_item_dietary_requirements"

    menu_item_id: Mapped[int] = mapped_column(
        ForeignKey("menu_items.id"),
        primary_key=True,
    )

    dietary_requirement_id: Mapped[int] = mapped_column(
        ForeignKey("dietary_requirements.id"),
        primary_key=True,
    )
