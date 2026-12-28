# backend/tests/conftest.py

import os
from unittest.mock import patch

import pytest

from fastapi.testclient import TestClient

from sqlalchemy import (
    create_engine,
    text,
)
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database import get_db
from app.main import app
from app.models.user import User


ALLOWED_TEST_DATABASE = "in_the_cuisine_test"


@pytest.fixture(scope="session")
def integration_engine():
    database_url = os.getenv("TEST_DATABASE_URL")

    if not database_url:
        pytest.fail("TEST_DATABASE_URL is not configured.")

    parsed_url = make_url(database_url)

    if (
        parsed_url.get_backend_name() != "postgresql"
        or parsed_url.database != ALLOWED_TEST_DATABASE
    ):
        pytest.fail(
            "Integration tests must use "
            "the in_the_cuisine_test PostgreSQL database."
        )

    engine = create_engine(
        database_url,
        pool_pre_ping=True,
    )

    try:
        with engine.connect() as connection:
            database_name = connection.scalar(
                text("SELECT current_database()")
            )

            if database_name != ALLOWED_TEST_DATABASE:
                pytest.fail("Connected to an unexpected database.")

        # Create the users table and its defined indexes.
        User.__table__.create(
            bind=engine,
            checkfirst=True,
        )

        yield engine

    finally:
        engine.dispose()


@pytest.fixture
def integration_db(integration_engine):
    connection = integration_engine.connect()

    transaction = connection.begin()

    session = Session(
        bind=connection,
        join_transaction_mode="create_savepoint",
    )

    try:
        yield session

    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture
def integration_client(integration_db):
    def override_get_db():
        yield integration_db

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            yield client

    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)


@pytest.fixture
def bypass_login_rate_limit():
    """
    Disable login rate limiting for tests that verify
    authentication behavior rather than rate limiting.

    Redis-backed authentication sessions remain enabled.
    """
    with patch("app.routers.auth.check_rate_limit"):
        yield