from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import relationship

from app.database import Base


class SocialIdentity(Base):
    __tablename__ = "social_identities"

    id = Column(Integer, primary_key=True)
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    provider = Column(String(50), nullable=False)
    issuer = Column(String(255), nullable=False)
    provider_user_id = Column(String(255), nullable=False)
    email = Column(String(255), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )


    __table_args__ = (
        UniqueConstraint(
            "issuer",
            "provider_user_id",
            name="uq_social_issuer_provider_user",
        ),
        CheckConstraint(
            "provider IN ('google', 'microsoft')",
            name="ck_social_identity_provider",
        ),
    )

    user = relationship("User", back_populates="social_identities")
