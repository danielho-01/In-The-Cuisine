# backend/app/models/__init__.py
"""
SQLAlchemy model package for In The Cuisine.

Imports all database models to ensure they are registered
with SQLAlchemy's declarative metadata.

These imports also expose the models through the
app.models package.

Usage:
    from app.models import User, Restaurant, MenuItem
"""

from app.models.authentication_type import AuthenticationType
from app.models.dietary_requirement import DietaryRequirement
from app.models.menu_item import MenuItem
from app.models.menu_item_dietary_requirement import MenuItemDietaryRequirement
from app.models.restaurant import Restaurant
from app.models.social_identity import SocialIdentity
from app.models.user import User
from app.models.user_authentication import UserAuthentication

__all__ = [
    "AuthenticationType",
    "DietaryRequirement",
    "MenuItem",
    "MenuItemDietaryRequirement",
    "Restaurant",
    "SocialIdentity",
    "User",
    "UserAuthentication",
]
