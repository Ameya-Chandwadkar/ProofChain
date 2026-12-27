"""Test fixtures. Each run rebuilds disposable proofchain_test* databases from the
migrations, so tests never touch the working 'proofchain' data."""

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app import audit, engagements
from app.cli import migrate
from app.config import get_settings
from app.db import make_engine, make_session_factory
from app.main import create_app


def _rebuild(name: str) -> tuple[str, str]:
    """Drop and recreate an empty test database. Returns (owner URL, runtime URL)."""
    assert name.startswith("proofchain_test")
    settings = get_settings()
    admin = create_engine(settings.owner_database_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {name}"))
        conn.execute(text(f"CREATE DATABASE {name} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"))
    admin.dispose()
    return tuple(
        make_url(url).set(database=name).render_as_string(hide_password=False)
        for url in (settings.owner_database_url, settings.database_url)
    )


@pytest.fixture
def empty_database():
    return _rebuild("proofchain_test_migration")


@pytest.fixture(scope="session")
def database_urls():
    urls = _rebuild("proofchain_test")
    migrate(*urls)
    return urls


@pytest.fixture(scope="session")
def engine(database_urls):
    """The runtime account, exactly as the web app connects."""
    eng = make_engine(database_urls[1])
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def owner_engine(database_urls):
    """The schema owner: stands in for an attacker with full database access."""
    eng = make_engine(database_urls[0])
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def session_factory(engine):
    return make_session_factory(engine)


@pytest.fixture
def db(session_factory):
    with session_factory() as session:
        yield session


@pytest.fixture
def client(engine):
    return TestClient(
        create_app(engine=engine), base_url="http://127.0.0.1", raise_server_exceptions=False
    )


@pytest.fixture
def form():
    return {
        "name": f"Engagement {uuid.uuid4().hex[:10]}",
        "client_name": "Fictional Client Ltd",
        "period_start": "2026-01-01",
        "period_end": "2026-12-31",
        "actor": "Test Associate",
        "actor_role": "associate",
    }


@pytest.fixture
def engagement(db, form):
    """A committed engagement with four audit events."""
    created = engagements.create_engagement(db, **form)
    for step in range(3):
        audit.append_event(
            db,
            engagement_id=created.id,
            event_type="test.step",
            actor="Tester",
            actor_role="manager",
            payload={"amount_cents": 1000 * (step + 1)},
        )
    db.commit()
    db.expunge_all()  # keep it readable without silently reopening a transaction
    return created
