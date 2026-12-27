"""Part 1 verification: schema, engagement isolation, hash-chained audit trail, append-only
enforcement, tamper detection, concurrency, and the web/API surface."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlalchemy.exc import DBAPIError, OperationalError, InternalError

from app import audit, engagements
from app.main import create_app
from app.models import GENESIS_HASH, AuditEvent, Engagement
from app.db import make_session_factory


def _new_engagement(db, name=None, actor="Test Associate", role="associate"):
    name = name or f"Engagement {uuid.uuid4().hex[:8]}"
    eng = engagements.create_engagement(
        db,
        name=name,
        client_name="Fictional Client Ltd",
        period_start="2026-01-01",
        period_end="2026-12-31",
        actor=actor,
        actor_role=role,
    )
    db.commit()
    return eng


# --- Schema ---------------------------------------------------------------

def test_migration_creates_expected_tables_and_triggers(engine):
    tables = set(inspect(engine).get_table_names())
    assert {"engagements", "audit_events", "alembic_version"} <= tables
    with engine.connect() as conn:
        triggers = {
            row[0]
            for row in conn.execute(text("SHOW TRIGGERS WHERE `Table` = 'audit_events'"))
        }
    assert {"audit_events_block_update", "audit_events_block_delete"} <= triggers


def test_database_enforces_engagement_period_check(db):
    with pytest.raises(DBAPIError):
        db.execute(
            text(
                "INSERT INTO engagements (id, slug, name, client_name, period_start, period_end, "
                "status, created_by, created_at) VALUES (:id, :slug, 'x', 'y', '2026-02-01', "
                "'2026-01-01', 'active', 'a', NOW(6))"
            ),
            {"id": str(uuid.uuid4()), "slug": f"bad-{uuid.uuid4().hex[:6]}"},
        )
    db.rollback()


# --- Engagement lifecycle and validation ----------------------------------

def test_create_engagement_writes_genesis_audit_event(db):
    eng = _new_engagement(db, name="Genesis Check")
    events = audit.list_events(db, eng.id)
    assert len(events) == 1
    first = events[0]
    assert first.seq == 1
    assert first.event_type == "engagement.created"
    assert first.prev_hash == GENESIS_HASH
    assert first.actor == "Test Associate"
    assert audit.verify_chain(db, eng.id).ok


def test_slug_is_derived_from_name(db):
    eng = _new_engagement(db, name="FY26 AI Governance Review!")
    assert eng.slug == "fy26-ai-governance-review"


def test_duplicate_slug_is_rejected_with_a_clear_message(db):
    _new_engagement(db, name="Duplicate Test Name")
    with pytest.raises(engagements.ValidationError, match="already exists"):
        engagements.create_engagement(
            db,
            name="Duplicate Test Name",
            client_name="C",
            period_start="2026-01-01",
            period_end="2026-02-01",
            actor="A",
            actor_role="associate",
        )
    db.rollback()


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"name": "  "}, "Engagement name is required"),
        ({"period_start": "2026-13-01"}, "valid date"),
        ({"period_end": "2025-01-01"}, "on or after"),
        ({"actor_role": "root"}, "Role must be one of"),
    ],
)
def test_invalid_input_is_rejected_before_any_write(db, kwargs, message):
    base = dict(
        name="Validation Case",
        client_name="C",
        period_start="2026-01-01",
        period_end="2026-06-30",
        actor="A",
        actor_role="associate",
    )
    base.update(kwargs)
    with pytest.raises(engagements.ValidationError, match=message):
        engagements.create_engagement(db, **base)
    db.rollback()


# --- Hash chain ------------------------------------------------------------

def test_events_are_sequential_and_linked(db):
    eng = _new_engagement(db)
    for i in range(3):
        audit.append_event(
            db,
            engagement_id=eng.id,
            event_type="test.step",
            actor="Tester",
            actor_role="manager",
            payload={"step": i},
        )
    db.commit()
    events = audit.list_events(db, eng.id)
    assert [e.seq for e in events] == [1, 2, 3, 4]
    for prev, cur in zip(events, events[1:]):
        assert cur.prev_hash == prev.row_hash
    assert audit.verify_chain(db, eng.id).ok


def test_append_rejects_unknown_role_and_missing_engagement(db):
    eng = _new_engagement(db)
    with pytest.raises(audit.AuditError):
        audit.append_event(db, engagement_id=eng.id, event_type="x", actor="a", actor_role="intern")
    with pytest.raises(audit.AuditError, match="does not exist"):
        audit.append_event(db, engagement_id=str(uuid.uuid4()), event_type="x", actor="a", actor_role="system")
    db.rollback()


# --- Append-only enforcement ----------------------------------------------

def test_database_blocks_update_of_audit_rows(db):
    eng = _new_engagement(db)
    with pytest.raises((OperationalError, InternalError, DBAPIError), match="append-only"):
        db.execute(text("UPDATE audit_events SET actor = 'Mallory' WHERE engagement_id = :e"), {"e": eng.id})
    db.rollback()


def test_database_blocks_delete_of_audit_rows(db):
    eng = _new_engagement(db)
    with pytest.raises((OperationalError, InternalError, DBAPIError), match="append-only"):
        db.execute(text("DELETE FROM audit_events WHERE engagement_id = :e"), {"e": eng.id})
    db.rollback()


def test_tampering_that_bypasses_triggers_is_detected(db, engine):
    """Simulate an attacker with raw database access who drops the trigger and edits a row.
    The hash chain must still expose the edit, and point at the first altered event."""
    eng = _new_engagement(db)
    for i in range(3):
        audit.append_event(
            db, engagement_id=eng.id, event_type="test.step", actor="Tester",
            actor_role="manager", payload={"amount_cents": 1000 * (i + 1)},
        )
    db.commit()
    assert audit.verify_chain(db, eng.id).ok
    # End this session's read transaction; an open one blocks DDL (metadata lock) below.
    db.rollback()

    with engine.begin() as conn:
        conn.execute(text("DROP TRIGGER audit_events_block_update"))
        try:
            conn.execute(
                text(
                    "UPDATE audit_events SET payload = :forged "
                    "WHERE engagement_id = :e AND seq = 3"
                ),
                {"forged": '{"amount_cents":999999}', "e": eng.id},
            )
        finally:
            conn.execute(
                text(
                    "CREATE TRIGGER audit_events_block_update BEFORE UPDATE ON audit_events "
                    "FOR EACH ROW SIGNAL SQLSTATE '45000' "
                    "SET MESSAGE_TEXT = 'audit_events is append-only: UPDATE is not permitted'"
                )
            )

    # End the old read snapshot (MySQL REPEATABLE READ) so the next read sees the tampered rows.
    db.rollback()
    result = audit.verify_chain(db, eng.id)
    assert not result.ok
    assert result.first_broken_seq == 3
    assert "altered" in result.reason


def test_concurrent_appends_keep_sequence_gap_free(session_factory):
    setup = session_factory()
    eng = _new_engagement(setup)
    setup.close()

    def writer(n: int) -> None:
        s = session_factory()
        try:
            audit.append_event(
                s, engagement_id=eng.id, event_type="test.concurrent", actor=f"w{n}",
                actor_role="system", payload={"n": n},
            )
            s.commit()
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(writer, range(24)))

    check = session_factory()
    try:
        result = audit.verify_chain(check, eng.id)
        assert result.ok, result.reason
        assert result.events_checked == 25  # 1 genesis + 24 concurrent writes
    finally:
        check.close()


# --- Isolation ------------------------------------------------------------

def test_engagements_have_independent_chains(db):
    a = _new_engagement(db, name="Isolation Alpha")
    b = _new_engagement(db, name="Isolation Beta")
    audit.append_event(db, engagement_id=a.id, event_type="a.only", actor="x", actor_role="system")
    db.commit()
    assert [e.seq for e in audit.list_events(db, a.id)] == [1, 2]
    assert [e.seq for e in audit.list_events(db, b.id)] == [1]
    assert all(e.engagement_id == b.id for e in audit.list_events(db, b.id))


# --- Web and API surface ---------------------------------------------------

@pytest.fixture
def client(engine):
    app = create_app(engine=engine)
    return TestClient(app)


def test_healthz_reports_database_ok(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "database": True}


def test_create_engagement_through_form_then_view_verified_trail(client):
    name = f"Web Flow {uuid.uuid4().hex[:6]}"
    resp = client.post(
        "/engagements",
        data={
            "name": name,
            "client_name": "Fictional Client Ltd",
            "period_start": "2026-01-01",
            "period_end": "2026-12-31",
            "actor": "Web Tester",
            "actor_role": "manager",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    location = resp.headers["location"]
    page = client.get(location)
    assert page.status_code == 200
    assert "Chain verified" in page.text
    assert "engagement.created" in page.text


def test_invalid_form_submission_shows_error_and_writes_nothing(client, engine):
    before = client.get("/api/engagements").json()
    resp = client.post(
        "/engagements",
        data={"name": "", "client_name": "C", "period_start": "2026-01-01",
              "period_end": "2026-02-01", "actor": "A", "actor_role": "associate"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/?error=")
    assert client.get("/api/engagements").json() == before


def test_unknown_engagement_returns_404_page(client):
    resp = client.get("/engagements/does-not-exist-xyz")
    assert resp.status_code == 404
    assert "not found" in resp.text.lower()


def test_api_verify_endpoint_reports_ok_chain(client, session_factory):
    s = session_factory()
    try:
        eng = _new_engagement(s, name=f"API Verify {uuid.uuid4().hex[:6]}")
        slug = eng.slug
    finally:
        s.close()
    body = client.get(f"/api/engagements/{slug}/audit/verify").json()
    assert body["ok"] is True
    assert body["events_checked"] == 1
