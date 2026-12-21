from sqlalchemy import String, Integer
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class AuthenticationType(Base):
    __tablename__ = "authentication_types"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    name: Mapped[str] = mapped_column(
        String(50),
        unique=True,
        nullable=False,
    )

    user_authentications = relationship(
        "UserAuthentication",
        back_populates="authentication_type",
    )
    