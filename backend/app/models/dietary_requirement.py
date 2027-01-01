from sqlalchemy import String
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from app.database import Base


class DietaryRequirement(Base):
    __tablename__ = "dietary_requirements"

    id: Mapped[int] = mapped_column(
        primary_key=True,
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    menu_items = relationship(
        "MenuItem",
        secondary="menu_item_dietary_requirements",
        back_populates="dietary_requirements",
    )
