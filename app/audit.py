"""Tamper-evident, hash-chained audit trail.

Hash definition (SHA-256, lowercase hex), per engagement:
    canonical = JSON({engagement_id, seq, event_type, actor, actor_role,
                      payload, created_at, prev_hash}) with sorted keys,
                      separators (",", ":"), ensure_ascii=False
    row_hash  = sha256(canonical)
The first event of an engagement uses prev_hash = 64 zeros (GENESIS_HASH).

Appends lock the engagement row (SELECT ... FOR UPDATE), so concurrent writers to
the same engagement are serialized and sequence numbers stay gap-free.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ACTOR_ROLES, GENESIS_HASH, AuditEvent, Engagement

TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%f"


class AuditError(Exception):
    """Raised when an audit event cannot be appended."""


@dataclass(frozen=True)
class ChainVerification:
    engagement_id: str
    ok: bool
    events_checked: int
    first_broken_seq: int | None
    reason: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "ok": self.ok,
            "events_checked": self.events_checked,
            "first_broken_seq": self.first_broken_seq,
            "reason": self.reason,
        }


def _canonical_payload(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_row_hash(
    *,
    engagement_id: str,
    seq: int,
    event_type: str,
    actor: str,
    actor_role: str,
    payload_text: str,
    created_at: dt.datetime,
    prev_hash: str,
) -> str:
    body = {
        "engagement_id": engagement_id,
        "seq": seq,
        "event_type": event_type,
        "actor": actor,
        "actor_role": actor_role,
        "payload": payload_text,
        "created_at": created_at.strftime(TIMESTAMP_FORMAT),
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def utc_now() -> dt.datetime:
    """Naive UTC timestamp with microseconds, matching the DATETIME(6) column."""
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def append_event(
    session: Session,
    *,
    engagement_id: str,
    event_type: str,
    actor: str,
    actor_role: str,
    payload: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append one event to an engagement's chain. Caller owns the transaction."""
    if actor_role not in ACTOR_ROLES:
        raise AuditError(f"unknown actor role: {actor_role!r}")
    if not event_type or len(event_type) > 64:
        raise AuditError("event_type must be 1-64 characters")

    locked = session.execute(
        select(Engagement.id).where(Engagement.id == engagement_id).with_for_update()
    ).scalar_one_or_none()
    if locked is None:
        raise AuditError(f"engagement {engagement_id!r} does not exist")

    last = session.execute(
        select(AuditEvent.seq, AuditEvent.row_hash)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(AuditEvent.seq.desc())
        .limit(1)
    ).first()
    seq = (last.seq + 1) if last else 1
    prev_hash = last.row_hash if last else GENESIS_HASH

    payload_text = _canonical_payload(payload or {})
    created_at = utc_now()
    row_hash = compute_row_hash(
        engagement_id=engagement_id,
        seq=seq,
        event_type=event_type,
        actor=actor,
        actor_role=actor_role,
        payload_text=payload_text,
        created_at=created_at,
        prev_hash=prev_hash,
    )
    event = AuditEvent(
        engagement_id=engagement_id,
        seq=seq,
        event_type=event_type,
        actor=actor,
        actor_role=actor_role,
        payload=payload_text,
        created_at=created_at,
        prev_hash=prev_hash,
        row_hash=row_hash,
    )
    session.add(event)
    session.flush()
    return event


def list_events(session: Session, engagement_id: str, limit: int | None = None) -> list[AuditEvent]:
    stmt = (
        select(AuditEvent)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(AuditEvent.seq.asc())
    )
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(session.execute(stmt).scalars())


def verify_chain(session: Session, engagement_id: str) -> ChainVerification:
    """Recompute every hash in the engagement's chain and report the first break."""
    events = list_events(session, engagement_id)
    expected_prev = GENESIS_HASH
    for index, event in enumerate(events, start=1):
        if event.seq != index:
            return ChainVerification(
                engagement_id, False, len(events), event.seq,
                f"sequence gap: expected seq {index}, found {event.seq}",
            )
        if event.prev_hash != expected_prev:
            return ChainVerification(
                engagement_id, False, len(events), event.seq,
                "previous-hash link does not match the preceding event",
            )
        recomputed = compute_row_hash(
            engagement_id=event.engagement_id,
            seq=event.seq,
            event_type=event.event_type,
            actor=event.actor,
            actor_role=event.actor_role,
            payload_text=event.payload,
            created_at=event.created_at,
            prev_hash=event.prev_hash,
        )
        if recomputed != event.row_hash:
            return ChainVerification(
                engagement_id, False, len(events), event.seq,
                "stored hash does not match recomputed hash (content was altered)",
            )
        expected_prev = event.row_hash
    return ChainVerification(engagement_id, True, len(events), None, None)
