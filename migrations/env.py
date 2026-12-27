"""Alembic environment. Migrations run as the schema owner, or against an explicit URL
(used by the test suite to target the disposable proofchain_test database)."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine

import app.models  # noqa: F401  - registers the models on Base.metadata
from app.config import get_settings
from app.db import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

if context.is_offline_mode():
    raise SystemExit("Offline mode is not supported: migration 0002 must read existing audit data.")

engine = create_engine(config.attributes.get("database_url") or get_settings().owner_database_url)
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
    # MySQL commits DDL implicitly; this commits the data changes that follow the last DDL.
    connection.commit()
engine.dispose()
