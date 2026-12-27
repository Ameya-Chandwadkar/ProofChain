"""Audit trail: sealing, tamper detection, receipts, privileges and concurrency."""

import concurrent.futures
from contextlib import contextmanager

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app import audit, engagements
from app.models import GENESIS_HASH, AuditEvent, AuditHead

TRIGGERS = ("audit_events_block_update", "audit_events_block_delete")


@contextmanager
def triggers_disabled(owner_engine):
    """Attack setup: the schema owner removes the append-only triggers."""
    with owner_engine.connect() as conn:
        # Fail fast if a test left a transaction open, rather than waiting on a metadata lock.
        conn.execute(text("SET SESSION lock_wait_timeout = 5"))
        saved = [conn.execute(text(f"SHOW CREATE TRIGGER {t}")).one()[2] for t in TRIGGERS]
        for trigger in TRIGGERS:
            conn.execute(text(f"DROP TRIGGER {trigger}"))
        try:
            yield conn
            conn.commit()
        finally:
            conn.rollback()
            for ddl in saved:
                conn.execute(text(ddl))


def attack(owner_engine, *statements, **params):
    with triggers_disabled(owner_engine) as conn:
        for statement in statements:
            conn.execute(text(statement), params)


def events_of(db, engagement_id):
    return list(
        db.scalars(
            select(AuditEvent).where(AuditEvent.engagement_id == engagement_id).order_by(AuditEvent.seq)
        )
    )


def test_events_are_sequential_linked_and_verified(db, engagement):
    events = events_of(db, engagement.id)
    assert [e.seq for e in events] == [1, 2, 3, 4]
    assert events[0].event_type == audit.CREATED_EVENT
    assert events[0].prev_hash == GENESIS_HASH
    assert all(cur.prev_hash == prev.row_hash for prev, cur in zip(events, events[1:]))
    result = audit.verify_chain(db, engagement.id)
    assert (result.ok, result.events_checked, result.reason) == (True, 4, None)


# --- Tampering by someone with full database access -------------------------

FORGED = '{"amount_cents":999999}'


@pytest.mark.parametrize(
    "statement, broken_seq, reason",
    [
        ("UPDATE audit_events SET payload = :forged WHERE engagement_id = :e AND seq = 3", 3, "content"),
        ("UPDATE audit_events SET actor = 'Mallory' WHERE engagement_id = :e AND seq = 2", 2, "content"),
        (
            "UPDATE audit_events SET created_at = '2020-01-01' WHERE engagement_id = :e AND seq = 4",
            4,
            "content",
        ),
        ("DELETE FROM audit_events WHERE engagement_id = :e AND seq = 2", 2, "missing"),
        ("DELETE FROM audit_events WHERE engagement_id = :e AND seq > 2", 3, "4 events but 2"),
        ("DELETE FROM audit_events WHERE engagement_id = :e", 1, "4 events but 0"),
        ("DELETE FROM audit_heads WHERE engagement_id = :e", None, "head is missing"),
        ("UPDATE audit_heads SET event_count = 9 WHERE engagement_id = :e", None, "head does not match"),
        ("UPDATE engagements SET client_name = 'Other' WHERE id = :e", None, "client_name"),
        ("UPDATE engagements SET created_by = 'Mallory' WHERE id = :e", None, "created_by"),
        ("UPDATE engagements SET status = 'archived' WHERE id = :e", None, "status"),
    ],
)
def test_tampering_is_detected(db, owner_engine, engagement, statement, broken_seq, reason):
    params = {"forged": FORGED} if ":forged" in statement else {}
    attack(owner_engine, statement, e=engagement.id, **params)
    result = audit.verify_chain(db, engagement.id)
    assert not result.ok
    assert result.first_broken_seq == broken_seq
    assert reason in result.reason


def test_forgery_resealed_without_the_key_is_detected(db, owner_engine, engagement, monkeypatch):
    """Rebuilding every hash consistently, but with the wrong key, must still fail."""
    events = events_of(db, engagement.id)
    db.expunge_all()  # otherwise rollback expires them and reading reopens a transaction
    db.rollback()
    real_settings = audit.get_settings()
    wrong_key = real_settings.model_copy(update={"audit_key": type(real_settings.audit_key)("x" * 48)})
    monkeypatch.setattr(audit, "get_settings", lambda: wrong_key)
    prev = GENESIS_HASH
    with triggers_disabled(owner_engine) as conn:
        for event in events:
            payload = FORGED if event.seq == 3 else event.payload
            forged = AuditEvent(
                engagement_id=event.engagement_id, seq=event.seq, event_type=event.event_type,
                actor=event.actor, actor_role=event.actor_role, payload=payload,
                created_at=event.created_at, prev_hash=prev,
            )
            row_hash = audit._event_hash(forged)
            conn.execute(
                text("UPDATE audit_events SET payload = :p, prev_hash = :v, row_hash = :h WHERE id = :i"),
                {"p": payload, "v": prev, "h": row_hash, "i": event.id},
            )
            prev = row_hash
        conn.execute(
            text("UPDATE audit_heads SET head_hash = :h, seal = :s WHERE engagement_id = :e"),
            {"h": prev, "s": audit._head_seal(engagement.id, 4, prev), "e": engagement.id},
        )
    assert audit.verify_chain(db, engagement.id).ok, "the forgery should be self-consistent"
    db.rollback()
    monkeypatch.undo()
    assert not audit.verify_chain(db, engagement.id).ok


def test_append_refuses_to_extend_an_altered_head(db, owner_engine, engagement):
    attack(owner_engine, "UPDATE audit_heads SET event_count = 2 WHERE engagement_id = :e", e=engagement.id)
    with pytest.raises(audit.AuditError, match="refusing to extend"):
        audit.append_event(db, engagement_id=engagement.id, event_type="x", actor="a", actor_role="system")


# --- Receipts ---------------------------------------------------------------


def test_receipt_exposes_a_rollback_to_an_older_copy(db, owner_engine, engagement):
    """Restoring old rows together with their genuine old head passes a plain check."""
    old_head = db.get_one(AuditHead, engagement.id)
    old = {"n": old_head.event_count, "h": old_head.head_hash, "s": old_head.seal}
    audit.append_event(db, engagement_id=engagement.id, event_type="late", actor="a", actor_role="system")
    db.commit()
    receipt = audit.issue_receipt(db, engagement.id)
    assert audit.verify_chain(db, engagement.id, receipt).ok
    db.rollback()

    attack(
        owner_engine,
        "DELETE FROM audit_events WHERE engagement_id = :e AND seq > :n",
        "UPDATE audit_heads SET event_count = :n, head_hash = :h, seal = :s WHERE engagement_id = :e",
        e=engagement.id,
        **old,
    )
    assert audit.verify_chain(db, engagement.id).ok
    result = audit.verify_chain(db, engagement.id, receipt)
    assert not result.ok
    assert "receipt" in result.reason


def test_receipt_stays_valid_as_the_trail_grows(db, engagement):
    receipt = audit.issue_receipt(db, engagement.id)
    audit.append_event(db, engagement_id=engagement.id, event_type="more", actor="a", actor_role="system")
    db.commit()
    assert audit.verify_chain(db, engagement.id, receipt).ok


@pytest.mark.parametrize(
    "change", [{"event_count": 1}, {"seal": "é"}, {"extra": 1}, {"engagement_id": "other"}]
)
def test_altered_receipt_is_rejected(db, engagement, change):
    receipt = {**audit.issue_receipt(db, engagement.id), **change}
    result = audit.verify_chain(db, engagement.id, receipt)
    assert not result.ok
    assert "receipt" in result.reason


# --- Database-level protection ----------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_events SET actor = 'Mallory'",
        "DELETE FROM audit_events",
        "TRUNCATE TABLE audit_events",
        "DROP TRIGGER audit_events_block_update",
        "DELETE FROM audit_heads",
        "UPDATE engagements SET name = 'x'",
        "DELETE FROM engagements",
    ],
)
def test_runtime_account_cannot_alter_history(db, engagement, statement):
    with pytest.raises(DBAPIError, match="denied"):
        db.execute(text(statement))


@pytest.mark.parametrize("statement", ["UPDATE audit_events SET actor = 'M'", "DELETE FROM audit_events"])
def test_triggers_block_even_the_schema_owner(owner_engine, engagement, statement):
    with owner_engine.connect() as conn, pytest.raises(DBAPIError, match="append-only"):
        conn.execute(text(statement))


# --- Appending ----------------------------------------------------------------


@pytest.mark.parametrize(
    "override, message",
    [
        ({"actor_role": "intern"}, "unknown actor role"),
        ({"actor": "x" * 129}, "actor must be"),
        ({"event_type": ""}, "event_type must be"),
        ({"payload": {"x": float("nan")}}, "not valid JSON"),
        ({"payload": {"x": object()}}, "not valid JSON"),
        ({"payload": {"x": "y" * 70_000}}, "exceeds"),
        ({"engagement_id": "missing"}, "no audit chain"),
    ],
)
def test_invalid_events_are_refused(db, engagement, override, message):
    event = {"engagement_id": engagement.id, "event_type": "t", "actor": "a", "actor_role": "system"}
    with pytest.raises(audit.AuditError, match=message):
        audit.append_event(db, **{**event, **override})


def test_append_after_an_earlier_read_in_the_same_transaction(session_factory, engagement):
    """Requests read the engagement before appending; a stale snapshot must not reuse a number."""
    with session_factory() as first, session_factory() as second:
        engagements.get_by_slug(first, engagement.slug)
        first.get(AuditHead, engagement.id)
        for session in (second, first):
            audit.append_event(
                session, engagement_id=engagement.id, event_type="t", actor="a", actor_role="system"
            )
            session.commit()
        result = audit.verify_chain(first, engagement.id)
        assert (result.ok, result.events_checked) == (True, 6)


def test_concurrent_appends_and_checks_stay_consistent(session_factory, engagement):
    def work(n: int) -> bool:
        with session_factory() as session:
            engagements.get_by_slug(session, engagement.slug)
            if n % 3 == 0:  # a check racing the writers must never raise a false alarm
                return audit.verify_chain(session, engagement.id).ok
            audit.append_event(
                session, engagement_id=engagement.id, event_type="c", actor=f"w{n}", actor_role="system"
            )
            session.commit()
            return True

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert all(pool.map(work, range(36)))
    with session_factory() as session:
        result = audit.verify_chain(session, engagement.id)
        assert (result.ok, result.events_checked) == (True, 28)


def test_rolled_back_event_leaves_no_trace(db, engagement):
    audit.append_event(db, engagement_id=engagement.id, event_type="t", actor="a", actor_role="system")
    db.rollback()
    assert audit.verify_chain(db, engagement.id).events_checked == 4
