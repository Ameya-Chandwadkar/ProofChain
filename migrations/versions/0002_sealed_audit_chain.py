"""Seal the audit chain with a key held outside the database, and record each chain's head.

Revision 0001 used plain SHA-256, which anyone with database access could recompute after
editing a row. This revision checks every existing chain under the old scheme, refuses to
continue if one is broken, and then re-seals it with HMAC-SHA256.

The hashing code is deliberately a frozen copy: migrations must not change when the app does.
"""

import hashlib
import hmac
import json

import sqlalchemy as sa
from alembic import op

from app.config import get_settings

revision = "0002_sealed_audit_chain"
down_revision = "0001_foundation"
branch_labels = None
depends_on = None

GENESIS = "0" * 64
BLOCK_UPDATE = """
    CREATE TRIGGER audit_events_block_update
    BEFORE UPDATE ON audit_events
    FOR EACH ROW
    SIGNAL SQLSTATE '45000'
    SET MESSAGE_TEXT = 'audit_events is append-only: UPDATE is not permitted'
"""


def _canonical(body: dict) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _body(row, prev_hash: str) -> dict:
    return {
        "engagement_id": row.engagement_id,
        "seq": row.seq,
        "event_type": row.event_type,
        "actor": row.actor,
        "actor_role": row.actor_role,
        "payload": row.payload,
        "created_at": row.created_at.strftime("%Y-%m-%dT%H:%M:%S.%f"),
        "prev_hash": prev_hash,
    }


def _sha(purpose: str, body: dict) -> str:
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def _hmac(purpose: str, body: dict) -> str:
    key = get_settings().audit_key.get_secret_value().encode()
    return hmac.new(key, f"{purpose}|{_canonical(body)}".encode(), hashlib.sha256).hexdigest()


def _rehash(conn, old, new) -> tuple[list[dict], dict[str, tuple[int, str]]]:
    """Verify every chain with `old`; return the row updates and heads computed with `new`."""
    updates: list[dict] = []
    heads: dict[str, tuple[int, str]] = {}
    for (engagement_id,) in conn.execute(sa.text("SELECT id FROM engagements")).all():
        rows = conn.execute(
            sa.text("SELECT * FROM audit_events WHERE engagement_id = :e ORDER BY seq"),
            {"e": engagement_id},
        ).all()
        if not rows:
            raise RuntimeError(f"engagement {engagement_id} has no audit events; investigate before migrating")
        old_prev = new_prev = GENESIS
        for expected_seq, row in enumerate(rows, start=1):
            if (
                row.seq != expected_seq
                or row.prev_hash != old_prev
                or row.row_hash != old("event", _body(row, old_prev))
            ):
                raise RuntimeError(
                    f"audit chain of engagement {engagement_id} is broken at event {expected_seq}; "
                    "investigate before migrating"
                )
            row_hash = new("event", _body(row, new_prev))
            updates.append({"id": row.id, "prev": new_prev, "hash": row_hash})
            old_prev, new_prev = row.row_hash, row_hash
        heads[engagement_id] = (len(rows), new_prev)
    return updates, heads


def _write_hashes(conn, updates: list[dict]) -> None:
    op.execute("DROP TRIGGER audit_events_block_update")
    try:
        if updates:
            conn.execute(
                sa.text("UPDATE audit_events SET prev_hash = :prev, row_hash = :hash WHERE id = :id"), updates
            )
    finally:
        op.execute(BLOCK_UPDATE)


def upgrade() -> None:
    conn = op.get_bind()
    # Computed before any DDL, so a broken chain leaves the database untouched.
    updates, heads = _rehash(conn, _sha, _hmac)

    op.create_table(
        "audit_heads",
        sa.Column(
            "engagement_id",
            sa.String(36),
            sa.ForeignKey("engagements.id", ondelete="RESTRICT", name="fk_audit_head_engagement"),
            primary_key=True,
        ),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("head_hash", sa.String(64), nullable=False),
        sa.Column("seal", sa.String(64), nullable=False),
        mysql_engine="InnoDB",
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_0900_ai_ci",
    )
    _write_hashes(conn, updates)
    for engagement_id, (count, head_hash) in heads.items():
        body = {"engagement_id": engagement_id, "event_count": count, "head_hash": head_hash}
        conn.execute(
            sa.text("INSERT INTO audit_heads VALUES (:engagement_id, :event_count, :head_hash, :seal)"),
            {**body, "seal": _hmac("head", body)},
        )


def downgrade() -> None:
    conn = op.get_bind()
    updates, _ = _rehash(conn, _hmac, _sha)
    _write_hashes(conn, updates)
    op.drop_table("audit_heads")
