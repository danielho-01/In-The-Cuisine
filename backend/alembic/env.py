import os

from logging.config import fileConfig
from pathlib import Path

from dotenv import load_dotenv

from alembic import context

from sqlalchemy import (
    engine_from_config,
    pool,
    text,
)

from sqlalchemy.engine import make_url

from app.database import Base

# Import all SQLAlchemy models
import app.models


# --------------------------------------------------
# Environment configuration
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[1]

load_dotenv(BASE_DIR / ".env")

config = context.config


# --------------------------------------------------
# Select database environment
# --------------------------------------------------

ALEMBIC_TARGET = os.getenv(
    "ALEMBIC_TARGET",
    "development",
)

if ALEMBIC_TARGET == "test":

    database_url = os.getenv("TEST_DATABASE_URL")

    if not database_url:
        raise ValueError(
            "TEST_DATABASE_URL environment variable is not set"
        )

    expected_database = "in_the_cuisine_test"

elif ALEMBIC_TARGET == "development":

    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise ValueError(
            "DATABASE_URL environment variable is not set"
        )

    expected_database = None

else:

    raise ValueError(
        f"Invalid ALEMBIC_TARGET: {ALEMBIC_TARGET}"
    )


# --------------------------------------------------
# Validate database configuration
# --------------------------------------------------

parsed_url = make_url(database_url)

if (
    expected_database is not None
    and parsed_url.database != expected_database
):
    raise RuntimeError(
        "Alembic test migrations must target "
        "in_the_cuisine_test"
    )


# Escape percent signs for ConfigParser interpolation
config.set_main_option(
    "sqlalchemy.url",
    database_url.replace("%", "%%"),
)


# --------------------------------------------------
# Logging configuration
# --------------------------------------------------

if config.config_file_name is not None:
    fileConfig(config.config_file_name)


# --------------------------------------------------
# SQLAlchemy metadata
# --------------------------------------------------

target_metadata = Base.metadata


# --------------------------------------------------
# Offline migrations
# --------------------------------------------------

def run_migrations_offline() -> None:

    url = config.get_main_option(
        "sqlalchemy.url"
    )

    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
        dialect_opts={
            "paramstyle": "named"
        },
    )

    with context.begin_transaction():
        context.run_migrations()


# --------------------------------------------------
# Online migrations
# --------------------------------------------------

def run_migrations_online() -> None:

    connectable = engine_from_config(
        config.get_section(
            config.config_ini_section,
            {},
        ),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    try:

        with connectable.connect() as connection:

            current_database = connection.scalar(
                text("SELECT current_database()")
            )

            # Verify actual connected database
            if current_database != parsed_url.database:
                raise RuntimeError(
                    "Connected database does not match "
                    "the configured database URL"
                )

            if (
                ALEMBIC_TARGET == "test"
                and current_database != "in_the_cuisine_test"
            ):
                raise RuntimeError(
                    "Refusing to migrate the wrong test database"
                )

            print(
                f"Alembic environment: {ALEMBIC_TARGET}"
            )

            print(
                f"Connected database: {current_database}"
            )

            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
            )

            with context.begin_transaction():
                context.run_migrations()
            
            # Explicitly commit the transaction so alembic_version and schema changes persist!
            connection.commit()

    finally:

        connectable.dispose()


# --------------------------------------------------
# Execute migrations
# --------------------------------------------------

if context.is_offline_mode():

    run_migrations_offline()

else:

    run_migrations_online()