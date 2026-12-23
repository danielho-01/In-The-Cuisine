import pytest

from sqlalchemy import select, func

from app.database import SessionLocal

from app.models.restaurant import Restaurant
from app.models.menu_item import MenuItem
from app.models.dietary_requirement import DietaryRequirement


@pytest.fixture
def db():
    session = SessionLocal()

    try:
        yield session
    finally:
        session.close()


def test_restaurants_exist(db):
    count = db.scalar(
        select(func.count()).select_from(Restaurant)
    )

    assert count >= 3


def test_menu_items_exist(db):
    count = db.scalar(
        select(func.count()).select_from(MenuItem)
    )

    assert count >= 6


def test_dietary_requirements_exist(db):
    count = db.scalar(
        select(func.count()).select_from(DietaryRequirement)
    )

    assert count >= 4