from sqlalchemy import (
    Integer,
    String,
    ForeignKey,
    UniqueConstraint,
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from app.database import Base


class UserAuthentication(Base):
    __tablename__ = "user_authentications"

    __table_args__ = (
        UniqueConstraint(
            "authentication_type_id",
            "provider_user_id",
            name="unique_authentication_provider_identity",
        ),
        UniqueConstraint(
            "user_id",
            "authentication_type_id",
            name="unique_user_authentication_type",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )

    authentication_type_id: Mapped[int] = mapped_column(
        ForeignKey("authentication_types.id"),
        nullable=False,
    )

    provider_user_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    user = relationship(
        "User",
        back_populates="authentications",
    )

    authentication_type = relationship(
        "AuthenticationType",
        back_populates="user_authentications",
    )
