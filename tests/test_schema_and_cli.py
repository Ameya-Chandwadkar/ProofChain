"""Schema consistency, the re-sealing migration, runtime privileges and the CLI."""

import datetime as dt
import hashlib
import json

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from app import audit, cli
from app.db import Base, make_engine, make_session_factory
from app.grants import RUNTIME_PRIVILEGES


def test_models_match_migrations(owner_engine):
    with owner_engine.connect() as conn:
        context = MigrationContext.configure(conn, opts={"compare_server_default": True})
        assert compare_metadata(context, Base.metadata) == []


def test_every_table_has_declared_runtime_privileges(owner_engine):
    assert set(inspect(owner_engine).get_table_names()) == set(RUNTIME_PRIVILEGES)


def _insert_revision_0001_data(owner_url: str, *, corrupt: bool) -> None:
    """An engagement with two events, hashed the way revision 0001's app did."""
    engine = create_engine(owner_url)
    record = {"name": "Old", "client_name": "C", "period_start": "2026-01-01", "period_end": "2026-02-01"}
    created_at, prev = dt.datetime(2026, 1, 2, 3, 4, 5, 678901), "0" * 64
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO engagements (id, slug, name, client_name, period_start, period_end, created_by, "
                "created_at) VALUES ('e1', 'old', :name, :client_name, :period_start, :period_end, 'A', :at)"
            ),
            {**record, "at": created_at},
        )
        for seq, (event_type, payload) in enumerate([("engagement.created", record), ("t", {"é": 1})], 1):
            row = {
                "engagement_id": "e1", "seq": seq, "event_type": event_type, "actor": "A",
                "actor_role": "manager", "prev_hash": prev,
                "payload": json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
                "created_at": created_at.strftime("%Y-%m-%dT%H:%M:%S.%f"),
            }
            canonical = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            prev = hashlib.sha256(canonical.encode()).hexdigest()
            if corrupt and seq == 2:
                row["actor"] = "Mallory"
            conn.execute(
                text(
                    "INSERT INTO audit_events (engagement_id, seq, event_type, actor, actor_role, payload, "
                    "created_at, prev_hash, row_hash) VALUES (:engagement_id, :seq, :event_type, :actor, "
                    ":actor_role, :payload, :at, :prev_hash, :row_hash)"
                ),
                {**row, "at": created_at, "row_hash": prev},
            )
    engine.dispose()


def test_migration_reseals_an_intact_existing_trail(empty_database):
    owner_url, runtime_url = empty_database
    cli.migrate(owner_url, runtime_url, "0001_foundation")
    _insert_revision_0001_data(owner_url, corrupt=False)
    cli.migrate(owner_url, runtime_url)
    engine = make_engine(runtime_url)
    with make_session_factory(engine)() as session:
        result = audit.verify_chain(session, "e1")
        assert (result.ok, result.events_checked) == (True, 2), result.reason
        audit.append_event(session, engagement_id="e1", event_type="t", actor="A", actor_role="manager")
        session.commit()
        assert audit.verify_chain(session, "e1").ok
    engine.dispose()


def test_migration_refuses_a_broken_trail_and_changes_nothing(empty_database):
    owner_url, runtime_url = empty_database
    cli.migrate(owner_url, runtime_url, "0001_foundation")
    _insert_revision_0001_data(owner_url, corrupt=True)
    with pytest.raises(RuntimeError, match="broken at event 2"):
        cli.migrate(owner_url, runtime_url)
    engine = create_engine(owner_url)
    assert "audit_heads" not in inspect(engine).get_table_names()
    engine.dispose()


# --- CLI ----------------------------------------------------------------------


def test_init_creates_unique_secrets_and_never_overwrites(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    assert cli.init_env(first) == cli.init_env(second) == 0
    original = first.read_text()
    assert original != second.read_text()
    assert cli.init_env(first) == 2
    assert first.read_text() == original


def test_example_env_lists_the_same_keys_as_init(tmp_path):
    cli.init_env(tmp_path / "env")

    def keys(path):
        return {line.split("=")[0] for line in path.read_text().splitlines() if line and line[0] != "#"}

    assert keys(tmp_path / "env") == keys(cli.PROJECT_ROOT / ".env.example")


def test_cli_receipt_and_verification(database_urls, engagement, tmp_path, monkeypatch, capsys):
    settings = cli.get_settings().model_copy(update={"database_url": database_urls[1]})
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    path = tmp_path / "receipt.json"
    assert cli.main(["verify-audit", engagement.slug]) == 0
    assert cli.main(["receipt", engagement.slug, str(path)]) == 0
    assert cli.main(["receipt", engagement.slug, str(path)]) == 2, "must not overwrite a receipt"
    assert cli.main(["verify-audit", engagement.slug, "--receipt", str(path)]) == 0
    path.write_text(path.read_text().replace('"event_count": 4', '"event_count": 3'))
    assert cli.main(["verify-audit", engagement.slug, "--receipt", str(path)]) == 1
    assert cli.main(["verify-audit", "missing"]) == 2
    assert "INTEGRITY CHECK FAILED" in capsys.readouterr().err
