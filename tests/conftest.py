"""Test fixtures. Every test run rebuilds a disposable proofchain_test database from the
migrations, so tests never touch the working 'proofchain' data."""

from __future__ import annotations

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.config import PROJECT_ROOT, get_settings
from app.db import make_engine, make_session_factory


def _test_url() -> str:
    base = make_url(get_settings().database_url)
    return base.set(database="proofchain_test").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def test_database_url() -> str:
    url = _test_url()
    base_url = make_url(get_settings().database_url)
    admin = create_engine(base_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text("DROP DATABASE IF EXISTS proofchain_test"))
        conn.execute(text("CREATE DATABASE proofchain_test CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"))
    admin.dispose()

    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "migrations"))
    cfg.attributes["database_url"] = url
    command.upgrade(cfg, "head")
    return url


@pytest.fixture(scope="session")
def engine(test_database_url):
    eng = make_engine(test_database_url)
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def session_factory(engine):
    return make_session_factory(engine)


@pytest.fixture
def db(session_factory):
    session: Session = session_factory()
    try:
        yield session
    finally:
        session.close()
