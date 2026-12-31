# backend/app/routers/menu_item.py

"""
Menu item API endpoints for In The Cuisine.

Supports:
    - Creating menu items.
    - Retrieving available menu items.
    - Retrieving individual menu items.
    - Updating menu item information.
    - Managing menu item dietary requirements.
    - Soft-deleting menu items.

Security and data integrity:
    - Soft-deleted menu items are excluded from retrieval.
    - Menu items must belong to an existing restaurant.
    - Dietary requirement IDs must reference existing records.
    - Missing menu items return HTTP 404.
"""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status,
)
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.dietary_requirement import DietaryRequirement
from app.models.menu_item import MenuItem
from app.models.restaurant import Restaurant
from app.schemas.menu_item import (
    MenuItemCreate,
    MenuItemDietaryRequirementsUpdate,
    MenuItemResponse,
    MenuItemUpdate,
)

router = APIRouter(
    prefix="/menu-items",
    tags=["Menu Items"],
)


# ============================================================
# Helper: Retrieve Active Menu Item
# ============================================================

def get_menu_item_or_404(
    menu_item_id: int,
    db: Session,
) -> MenuItem:
    """
    Retrieve a non-deleted menu item.

    Args:
        menu_item_id: Database identifier of the menu item.
        db: Synchronous SQLAlchemy session.

    Returns:
        MenuItem: Existing, non-deleted menu item.

    Raises:
        HTTPException:
            HTTP 404 if the menu item does not exist
            or has been soft-deleted.
    """

    menu_item = (
        db.query(MenuItem)
        .filter(
            MenuItem.id == menu_item_id,
            MenuItem.deleted_at.is_(None),
        )
        .first()
    )

    if menu_item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Menu item not found",
        )

    return menu_item


# ============================================================
# Create Menu Item
# ============================================================

@router.post(
    "/",
    response_model=MenuItemResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_menu_item(
    menu_item: MenuItemCreate,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    """
    Create a menu item for an existing restaurant.

    Args:
        menu_item: Validated menu item creation data.
        db: Synchronous SQLAlchemy session.

    Returns:
        MenuItem: Newly created menu item.

    Raises:
        HTTPException:
            HTTP 404 if the restaurant does not exist
            or has been soft-deleted.
    """

    restaurant = (
        db.query(Restaurant)
        .filter(
            Restaurant.id == menu_item.restaurant_id,
            Restaurant.deleted_at.is_(None),
        )
        .first()
    )

    if restaurant is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Restaurant not found",
        )

    new_menu_item = MenuItem(
        **menu_item.model_dump(),
    )

    db.add(new_menu_item)

    db.commit()

    db.refresh(new_menu_item)

    return new_menu_item


# ============================================================
# List Menu Items
# ============================================================

@router.get(
    "/",
    response_model=list[MenuItemResponse],
)
def get_menu_items(
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    """
    Retrieve all non-deleted menu items.

    Args:
        db: Synchronous SQLAlchemy session.

    Returns:
        list[MenuItemResponse]:
            Available menu items excluding soft-deleted records.
    """

    return (
        db.query(MenuItem)
        .filter(
            MenuItem.deleted_at.is_(None),
        )
        .all()
    )


# ============================================================
# Retrieve Menu Item
# ============================================================

@router.get(
    "/{menu_item_id}",
    response_model=MenuItemResponse,
)
def get_menu_item(
    menu_item_id: int,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    """
    Retrieve an individual non-deleted menu item.

    Args:
        menu_item_id: Database identifier.
        db: Synchronous SQLAlchemy session.

    Returns:
        MenuItem: Requested menu item.

    Raises:
        HTTPException:
            HTTP 404 if the menu item is unavailable.
    """

    return get_menu_item_or_404(
        menu_item_id,
        db,
    )


# ============================================================
# Update Menu Item
# ============================================================

@router.put(
    "/{menu_item_id}",
    response_model=MenuItemResponse,
)
def update_menu_item(
    menu_item_id: int,
    payload: MenuItemUpdate,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    """
    Update an existing menu item.

    Args:
        menu_item_id: Menu item identifier.
        payload: Fields to update.
        db: Synchronous SQLAlchemy session.

    Returns:
        MenuItem: Updated menu item.

    Raises:
        HTTPException:
            HTTP 404 if the menu item does not exist.
    """

    menu_item = get_menu_item_or_404(
        menu_item_id,
        db,
    )

    update_data = payload.model_dump(
        exclude_unset=True,
    )

    for field, value in update_data.items():
        setattr(
            menu_item,
            field,
            value,
        )

    db.commit()

    db.refresh(menu_item)

    return menu_item


# ============================================================
# Update Dietary Requirements
# ============================================================

@router.put(
    "/{menu_item_id}/dietary-requirements",
    response_model=MenuItemResponse,
)
def update_menu_item_dietary_requirements(
    menu_item_id: int,
    payload: MenuItemDietaryRequirementsUpdate,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    """
    Replace the dietary requirements associated with a menu item.

    Args:
        menu_item_id: Menu item identifier.
        payload: Dietary requirement identifiers.
        db: Synchronous SQLAlchemy session.

    Returns:
        MenuItem: Menu item with updated dietary requirements.

    Raises:
        HTTPException:
            HTTP 404 if the menu item or any requested
            dietary requirement does not exist.
    """

    menu_item = get_menu_item_or_404(
        menu_item_id,
        db,
    )

    requested_ids = set(
        payload.dietary_requirement_ids
    )

    dietary_requirements = (
        db.query(DietaryRequirement)
        .filter(
            DietaryRequirement.id.in_(
                requested_ids
            )
        )
        .all()
    )

    if len(dietary_requirements) != len(requested_ids):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or more dietary requirements not found",
        )

    menu_item.dietary_requirements = dietary_requirements

    db.commit()

    db.refresh(menu_item)

    return menu_item


# ============================================================
# Soft Delete Menu Item
# ============================================================

@router.delete(
    "/{menu_item_id}",
   status_code=status.HTTP_204_NO_CONTENT,
)
def delete_menu_item(
    menu_item_id: int,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    """
    Soft-delete an existing menu item.

    Args:
        menu_item_id: Menu item identifier.
        db: Synchronous SQLAlchemy session.

    Raises:
        HTTPException:
            HTTP 404 if the menu item does not exist
            or has already been deleted.

    Notes:
        The database record is preserved.
        The deleted_at timestamp is set to UTC.
    """

    menu_item = get_menu_item_or_404(
        menu_item_id,
        db,
    )

    menu_item.deleted_at = datetime.now(UTC)

    db.commit()