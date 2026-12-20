"""Idempotent SQLAlchemy seed data for In The Cuisine.

Run from the backend directory after: alembic upgrade head
    python -m scripts.seed

Uses SQLAlchemy Core against the existing database schema, so no new model
imports are needed. It looks for an engine in app.database; if unavailable,
set DATABASE_URL in the environment (same database used by Alembic).

Only illustrative development data. No accounts, password hashes or real
OAuth identities are created.
"""

from __future__ import annotations

import os
from decimal import Decimal

from sqlalchemy import MetaData, Table, create_engine, func, inspect, insert, select
from sqlalchemy.engine import Connection, Engine


RESTAURANTS = [
    ("Bella Napoli", "Fresh Italian pizza and pasta", "18 Market Square, Milton Keynes", "01908000101", "Italian"),
    ("Spice Garden", "Indian curries and rice dishes", "27 High Street, Milton Keynes", "01908000102", "Indian"),
    ("Green Kitchen", "Plant-forward bowls and salads", "5 Station Road, Milton Keynes", "01908000103", "Healthy"),
]

MENU_ITEMS = [
    ("Bella Napoli", "Margherita Pizza", "Tomato, mozzarella, fresh basil", "10.50", "Pizza"),
    ("Bella Napoli", "Mushroom Pizza", "Mushrooms, mozzarella, tomato sauce", "12.00", "Pizza"),
    ("Spice Garden", "Vegetable Curry", "Seasonal vegetables in a spiced sauce", "11.25", "Curry"),
    ("Spice Garden", "Chicken Biryani", "Spiced rice with chicken", "13.50", "Rice"),
    ("Green Kitchen", "Rainbow Salad", "Mixed vegetables and fresh greens", "9.50", "Salad"),
    ("Green Kitchen", "Chickpea Bowl", "Chickpeas, rice and roasted vegetables", "10.75", "Bowl"),
]

DIETARY_REQUIREMENTS = ("Vegetarian", "Vegan", "Halal", "Nut free")

ITEM_TAGS = [
    ("Bella Napoli", "Margherita Pizza", "Vegetarian"),
    ("Bella Napoli", "Mushroom Pizza", "Vegetarian"),
    ("Spice Garden", "Vegetable Curry", "Vegan"),
    ("Spice Garden", "Vegetable Curry", "Vegetarian"),
    ("Green Kitchen", "Rainbow Salad", "Vegan"),
    ("Green Kitchen", "Rainbow Salad", "Vegetarian"),
    ("Green Kitchen", "Chickpea Bowl", "Vegan"),
    ("Green Kitchen", "Chickpea Bowl", "Vegetarian"),
]

AUTHENTICATION_TYPES = ("password", "microsoft", "google")


def get_engine() -> Engine:
    # Prefer the application's configured connection for consistency with Alembic.
    try:
        from app.database import engine  # type: ignore
        return engine
    except (ImportError, AttributeError):
        database_url = os.environ.get("DATABASE_URL")
        if not database_url:
            raise RuntimeError("No app.database.engine found. Set DATABASE_URL to your PostgreSQL database.")
        return create_engine(database_url)


def lookup_id(connection: Connection, table: Table, name: str, *, extra=None) -> int | None:
    query = select(table.c.id).where(func.lower(table.c.name) == name.lower())
    if extra is not None:
        query = query.where(extra)
    return connection.execute(query).scalar_one_or_none()


def main() -> None:
    engine = get_engine()
    required = {"restaurants", "menu_items", "dietary_requirements", "menu_item_dietary_requirements"}
    present = set(inspect(engine).get_table_names())
    missing = required - present
    if missing:
        raise RuntimeError(
            "Missing database tables: " + ", ".join(sorted(missing))
            + ". Run/fix `alembic upgrade head` before seeding."
        )

    metadata = MetaData()
    restaurants = Table("restaurants", metadata, autoload_with=engine)
    menu_items = Table("menu_items", metadata, autoload_with=engine)
    dietary = Table("dietary_requirements", metadata, autoload_with=engine)
    menu_tags = Table("menu_item_dietary_requirements", metadata, autoload_with=engine)
    auth = Table("authentication_types", metadata, autoload_with=engine) if "authentication_types" in present else None

    counts = dict(restaurants=0, menu_items=0, dietary_requirements=0, item_tags=0, authentication_types=0)
    with engine.begin() as conn:
        # Names are treated as seed keys. This is intended for local dev seed data.
        if auth is not None:
            for name in AUTHENTICATION_TYPES:
                if lookup_id(conn, auth, name) is None:
                    conn.execute(insert(auth).values(name=name))
                    counts["authentication_types"] += 1

        for name, description, address, phone, cuisine in RESTAURANTS:
            if lookup_id(conn, restaurants, name) is None:
                conn.execute(insert(restaurants).values(
                    name=name, description=description, address=address,
                    phone_number=phone, cuisine_type=cuisine,
                ))
                counts["restaurants"] += 1

        for name in DIETARY_REQUIREMENTS:
            if lookup_id(conn, dietary, name) is None:
                conn.execute(insert(dietary).values(name=name))
                counts["dietary_requirements"] += 1

        for restaurant_name, name, description, price, food_type in MENU_ITEMS:
            restaurant_id = lookup_id(conn, restaurants, restaurant_name)
            if restaurant_id is None:
                raise RuntimeError(f"Restaurant not found: {restaurant_name}")
            existing_item = conn.execute(
                select(menu_items.c.id).where(
                    menu_items.c.restaurant_id == restaurant_id,
                    func.lower(menu_items.c.name) == name.lower(),
                )
            ).scalar_one_or_none()
            if existing_item is None:
                conn.execute(insert(menu_items).values(
                    restaurant_id=restaurant_id, name=name, description=description,
                    price=Decimal(price), image_url=None,
                    is_available=True, food_type=food_type,
                ))
                counts["menu_items"] += 1

        for restaurant_name, menu_name, dietary_name in ITEM_TAGS:
            restaurant_id = lookup_id(conn, restaurants, restaurant_name)
            requirement_id = lookup_id(conn, dietary, dietary_name)
            item_id = conn.execute(select(menu_items.c.id).where(
                menu_items.c.restaurant_id == restaurant_id,
                func.lower(menu_items.c.name) == menu_name.lower(),
            )).scalar_one_or_none()
            if item_id is None or requirement_id is None:
                raise RuntimeError(f"Missing item or dietary requirement: {menu_name} / {dietary_name}")
            association = conn.execute(select(menu_tags.c.menu_item_id).where(
                menu_tags.c.menu_item_id == item_id,
                menu_tags.c.dietary_requirement_id == requirement_id,
            )).first()
            if association is None:
                conn.execute(insert(menu_tags).values(
                    menu_item_id=item_id, dietary_requirement_id=requirement_id
                ))
                counts["item_tags"] += 1

    print("Seed completed. New rows inserted:")
    for table, count in counts.items():
        print(f"  {table}: {count}")
    if auth is None:
        print("  authentication_types: skipped (ITC-101 migration not applied)")
    print("Safe to rerun; existing sample rows are not duplicated.")


if __name__ == "__main__":
    main()
