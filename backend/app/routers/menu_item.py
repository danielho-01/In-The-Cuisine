from datetime import datetime, UTC

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.menu_item import MenuItem
from app.models.restaurant import Restaurant
from app.models.dietary_requirement import DietaryRequirement
from app.schemas.menu_item import (
    MenuItemCreate,
    MenuItemResponse,
    MenuItemUpdate,
    MenuItemDietaryRequirementsUpdate,
)

router = APIRouter(
    prefix="/menu-items",
    tags=["Menu Items"],
)


@router.post(
    "/",
    response_model=MenuItemResponse,
    status_code=201,
)
def create_menu_item(
    menu_item: MenuItemCreate,
    db: Session = Depends(get_db),
):
    restaurant = (
        db.query(Restaurant)
        .filter(Restaurant.id == menu_item.restaurant_id)
        .first()
    )

    if not restaurant:
        raise HTTPException(
            status_code=404,
            detail="Restaurant not found",
        )

    new_menu_item = MenuItem(
        **menu_item.model_dump(),
    )

    db.add(new_menu_item)
    db.commit()
    db.refresh(new_menu_item)

    return new_menu_item


@router.get(
    "/",
    response_model=list[MenuItemResponse],
)
def get_menu_items(
    db: Session = Depends(get_db),
):
    return (
        db.query(MenuItem)
        .filter(MenuItem.deleted_at.is_(None))
        .all()
    )


@router.get(
    "/{menu_item_id}",
    response_model=MenuItemResponse,
)
def get_menu_item(
    menu_item_id: int,
    db: Session = Depends(get_db),
):
    menu_item = (
        db.query(MenuItem)
        .filter(
            MenuItem.id == menu_item_id,
            MenuItem.deleted_at.is_(None),
        )
        .first()
    )

    if not menu_item:
        raise HTTPException(
            status_code=404,
            detail="Menu item not found",
        )

    return menu_item


@router.put(
    "/{menu_item_id}",
    response_model=MenuItemResponse,
)
def update_menu_item(
    menu_item_id: int,
    payload: MenuItemUpdate,
    db: Session = Depends(get_db),
):
    menu_item = (
        db.query(MenuItem)
        .filter(
            MenuItem.id == menu_item_id,
            MenuItem.deleted_at.is_(None),
        )
        .first()
    )

    if not menu_item:
        raise HTTPException(
            status_code=404,
            detail="Menu item not found",
        )

    update_data = payload.model_dump(
        exclude_unset=True,
    )

    for field, value in update_data.items():
        setattr(menu_item, field, value)

    db.commit()
    db.refresh(menu_item)

    return menu_item


@router.put(
    "/{menu_item_id}/dietary-requirements",
    response_model=MenuItemResponse,
)
def update_menu_item_dietary_requirements(
    menu_item_id: int,
    payload: MenuItemDietaryRequirementsUpdate,
    db: Session = Depends(get_db),
):
    menu_item = (
        db.query(MenuItem)
        .filter(
            MenuItem.id == menu_item_id,
            MenuItem.deleted_at.is_(None),
        )
        .first()
    )

    if not menu_item:
        raise HTTPException(
            status_code=404,
            detail="Menu item not found",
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

    if len(dietary_requirements) != len(
        requested_ids
    ):
        raise HTTPException(
            status_code=404,
            detail="One or more dietary requirements not found",
        )

    menu_item.dietary_requirements = dietary_requirements

    db.commit()
    db.refresh(menu_item)

    return menu_item


@router.delete(
    "/{menu_item_id}",
    status_code=204,
)
def delete_menu_item(
    menu_item_id: int,
    db: Session = Depends(get_db),
):
    menu_item = (
        db.query(MenuItem)
        .filter(
            MenuItem.id == menu_item_id,
            MenuItem.deleted_at.is_(None),
        )
        .first()
    )

    if not menu_item:
        raise HTTPException(
            status_code=404,
            detail="Menu item not found",
        )

    menu_item.deleted_at = datetime.now(UTC)

    db.commit()

