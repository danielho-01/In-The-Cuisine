from sqlalchemy.orm import Session

from app.core.roles import UserRole
from app.core.security import hash_password
from app.models.user import User


def create_user(
    db: Session,
    name: str,
    email: str,
    password: str,
) -> User:
    user = User(
        name=name,
        email=email,
        hashed_password=hash_password(password),
        role=UserRole.CUSTOMER,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user
