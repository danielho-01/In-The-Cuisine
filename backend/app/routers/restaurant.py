from datetime import (
    UTC,
    datetime,
)
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.restaurant import Restaurant
from app.schemas.restaurant import (
    RestaurantCreate,
    RestaurantResponse,
    RestaurantUpdate,
)

router = APIRouter(
    prefix="/restaurants",
    tags=["Restaurants"],
)


def get_restaurant_or_404(
    restaurant_id: int,
    db: Session,
) -> Restaurant:
    restaurant = (
        db.query(Restaurant)
        .filter(
            Restaurant.id == restaurant_id,
            Restaurant.deleted_at.is_(None),
        )
        .first()
    )

    if not restaurant:
        raise HTTPException(
            status_code=404,
            detail="Restaurant not found",
        )

    return restaurant


@router.post(
    "/",
    response_model=RestaurantResponse,
    status_code=201,
)
def create_restaurant(
    data: RestaurantCreate,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    restaurant = Restaurant(
        **data.model_dump()
    )

    db.add(restaurant)
    db.commit()
    db.refresh(restaurant)

    return restaurant


@router.get(
    "/",
    response_model=list[RestaurantResponse],
)
def get_restaurants(
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    return (
        db.query(Restaurant)
        .filter(
            Restaurant.deleted_at.is_(None)
        )
        .all()
    )


@router.get(
    "/{restaurant_id}",
    response_model=RestaurantResponse,
)
def get_restaurant(
    restaurant_id: int,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    return get_restaurant_or_404(
        restaurant_id,
        db,
    )


@router.put(
    "/{restaurant_id}",
    response_model=RestaurantResponse,
)
def update_restaurant(
    restaurant_id: int,
    data: RestaurantUpdate,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    restaurant = get_restaurant_or_404(
        restaurant_id,
        db,
    )

    update_data = data.model_dump(
        exclude_unset=True,
    )

    for field, value in update_data.items():
        setattr(
            restaurant,
            field,
            value,
        )

    db.commit()
    db.refresh(restaurant)

    return restaurant


@router.delete(
    "/{restaurant_id}",
)
def delete_restaurant(
    restaurant_id: int,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    restaurant = get_restaurant_or_404(
        restaurant_id,
        db,
    )

    restaurant.deleted_at = datetime.now(
        UTC,
    )

    db.commit()

    return {
        "message": "Restaurant deleted",
    }