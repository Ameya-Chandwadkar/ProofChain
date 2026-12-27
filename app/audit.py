"""Tamper-evident audit trail.

Each event is sealed with HMAC-SHA256 over its canonical JSON content plus the previous
event's seal. The key (PROOFCHAIN_AUDIT_KEY) lives outside the database, so someone with
full database access can edit rows but cannot recompute valid seals.

    canonical = JSON({engagement_id, seq, event_type, actor, actor_role, payload,
                      created_at, prev_hash}), sorted keys, compact separators, UTF-8
    row_hash  = HMAC-SHA256(key, "event|" + canonical)

audit_heads stores the sealed event count and newest row_hash per engagement, which exposes
deleted events. Restoring an entire older copy of the database would still be internally
consistent; only a receipt kept outside the database (see issue_receipt) exposes that.
"""

import datetime as dt
import hashlib
import hmac
import json
from contextlib import closing
from dataclasses import asdict, dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ACTOR_ROLES, GENESIS_HASH, AuditEvent, AuditHead, Engagement

TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%f"
CREATED_EVENT = "engagement.created"
MAX_PAYLOAD_BYTES = 60_000  # below MySQL's 65,535-byte TEXT limit


class AuditError(Exception):
    """Raised when an audit event or receipt cannot be produced."""


@dataclass(frozen=True)
class ChainVerification:
    engagement_id: str
    ok: bool
    events_checked: int
    first_broken_seq: int | None = None
    reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def utc_now() -> dt.datetime:
    """Naive UTC timestamp with microseconds, matching the DATETIME(6) columns."""
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def _canonical(body: dict[str, Any]) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _seal(purpose: str, body: dict[str, Any]) -> str:
    key = get_settings().audit_key.get_secret_value().encode()
    return hmac.new(key, f"{purpose}|{_canonical(body)}".encode(), hashlib.sha256).hexdigest()


def _event_hash(event: AuditEvent) -> str:
    return _seal(
        "event",
        {
            "engagement_id": event.engagement_id,
            "seq": event.seq,
            "event_type": event.event_type,
            "actor": event.actor,
            "actor_role": event.actor_role,
            "payload": event.payload,
            "created_at": event.created_at.strftime(TIMESTAMP_FORMAT),
            "prev_hash": event.prev_hash,
        },
    )


def _head_seal(engagement_id: str, event_count: int, head_hash: str) -> str:
    return _seal(
        "head", {"engagement_id": engagement_id, "event_count": event_count, "head_hash": head_hash}
    )


def _head_is_sealed(head: AuditHead) -> bool:
    expected = _head_seal(head.engagement_id, head.event_count, head.head_hash)
    return hmac.compare_digest(expected, head.seal)


def open_chain(session: Session, engagement_id: str) -> None:
    """Create the empty chain for a new engagement."""
    session.add(
        AuditHead(
            engagement_id=engagement_id,
            event_count=0,
            head_hash=GENESIS_HASH,
            seal=_head_seal(engagement_id, 0, GENESIS_HASH),
        )
    )
    session.flush()


def append_event(
    session: Session,
    *,
    engagement_id: str,
    event_type: str,
    actor: str,
    actor_role: str,
    payload: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append one event to an engagement's chain. The caller owns the transaction."""
    if actor_role not in ACTOR_ROLES:
        raise AuditError(f"unknown actor role: {actor_role!r}")
    if not 1 <= len(event_type) <= 64:
        raise AuditError("event_type must be 1-64 characters")
    if not 1 <= len(actor) <= 128:
        raise AuditError("actor must be 1-128 characters")
    try:
        payload_text = _canonical(payload or {})
    except (TypeError, ValueError) as exc:
        raise AuditError(f"payload is not valid JSON data: {exc}") from exc
    if len(payload_text.encode()) > MAX_PAYLOAD_BYTES:
        raise AuditError(f"payload exceeds {MAX_PAYLOAD_BYTES} bytes; store the evidence and reference it")

    # Locking the head serializes writers. A locking read also returns the latest committed
    # row, where a plain read could reuse an older snapshot from earlier in the transaction.
    head = session.execute(
        select(AuditHead)
        .where(AuditHead.engagement_id == engagement_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if head is None:
        raise AuditError(f"no audit chain exists for engagement {engagement_id!r}")
    if not _head_is_sealed(head):
        raise AuditError("the audit chain head has been altered; refusing to extend it")

    event = AuditEvent(
        engagement_id=engagement_id,
        seq=head.event_count + 1,
        event_type=event_type,
        actor=actor,
        actor_role=actor_role,
        payload=payload_text,
        created_at=utc_now(),
        prev_hash=head.head_hash,
    )
    event.row_hash = _event_hash(event)
    session.add(event)
    head.event_count = event.seq
    head.head_hash = event.row_hash
    head.seal = _head_seal(engagement_id, event.seq, event.row_hash)
    session.flush()
    return event


def recent_events(session: Session, engagement_id: str, limit: int) -> list[AuditEvent]:
    """Newest events first."""
    return list(
        session.scalars(
            select(AuditEvent)
            .where(AuditEvent.engagement_id == engagement_id)
            .order_by(AuditEvent.seq.desc())
            .limit(limit)
        )
    )


def _record_mismatch(engagement: Engagement, created: AuditEvent) -> str | None:
    """Compare the engagement row with the details sealed in its creation event."""
    if created.event_type != CREATED_EVENT:
        return f"the first event is not {CREATED_EVENT}"
    current = {
        "name": engagement.name,
        "slug": engagement.slug,
        "client_name": engagement.client_name,
        "period_start": engagement.period_start.isoformat(),
        "period_end": engagement.period_end.isoformat(),
    }
    changed = [k for k, v in json.loads(created.payload).items() if k in current and current[k] != v]
    if engagement.created_by != created.actor:
        changed.append("created_by")
    # Nothing can archive an engagement yet, so any other status was set outside the app.
    if engagement.status != "active":
        changed.append("status")
    if changed:
        return "the engagement record no longer matches its creation event: " + ", ".join(sorted(changed))
    return None


def verify_chain(
    session: Session, engagement_id: str, receipt: dict[str, Any] | None = None
) -> ChainVerification:
    """Recompute every seal and report the first problem found.

    With a receipt, also prove the current trail still contains the history it attests to.
    """
    checked = 0

    def broken(reason: str, seq: int | None = None) -> ChainVerification:
        return ChainVerification(engagement_id, False, checked, seq, reason)

    engagement = session.get(Engagement, engagement_id, populate_existing=True)
    if engagement is None:
        return broken("the engagement record is missing")
    if receipt is not None and (problem := _receipt_problem(receipt, engagement_id)):
        return broken(problem)

    record_problem = None
    receipt_matched = False
    prev_hash = GENESIS_HASH
    query = (
        select(AuditEvent)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(AuditEvent.seq)
        .execution_options(yield_per=500, populate_existing=True)
    )
    with closing(session.scalars(query)) as events:
        for expected_seq, event in enumerate(events, start=1):
            if event.seq != expected_seq:
                return broken(f"event {expected_seq} is missing", expected_seq)
            if event.prev_hash != prev_hash:
                return broken("the link to the preceding event does not match", event.seq)
            if not hmac.compare_digest(_event_hash(event), event.row_hash):
                return broken("the event's content does not match its seal", event.seq)
            if event.seq == 1:
                record_problem = _record_mismatch(engagement, event)
            if receipt is not None and event.seq == receipt["event_count"]:
                receipt_matched = event.row_hash == receipt["head_hash"]
            prev_hash = event.row_hash
            checked += 1

    head = session.get(AuditHead, engagement_id, populate_existing=True)
    if head is None:
        return broken("the chain head is missing")
    if not _head_is_sealed(head):
        return broken("the chain head does not match its seal")
    if checked != head.event_count:
        return broken(
            f"the sealed head records {head.event_count} events but {checked} are present",
            min(checked, head.event_count) + 1,
        )
    if checked == 0:
        return broken("the trail has no creation event")
    if prev_hash != head.head_hash:
        return broken("the newest event does not match the sealed head", checked)
    if record_problem:
        return broken(record_problem)
    if receipt is not None and not receipt_matched:
        return broken("the trail no longer contains the history recorded in the receipt")
    return ChainVerification(engagement_id, True, checked)


# --- Receipts --------------------------------------------------------------

RECEIPT_FIELDS = ("engagement_id", "event_count", "head_hash", "issued_at")


def issue_receipt(session: Session, engagement_id: str) -> dict[str, Any]:
    """Sealed statement of the trail's current state, to be stored outside the database."""
    result = verify_chain(session, engagement_id)
    if not result.ok:
        raise AuditError(f"cannot issue a receipt for a trail that fails verification: {result.reason}")
    head = session.get_one(AuditHead, engagement_id)
    body = {
        "engagement_id": engagement_id,
        "event_count": head.event_count,
        "head_hash": head.head_hash,
        "issued_at": utc_now().strftime(TIMESTAMP_FORMAT) + "Z",
    }
    return {**body, "seal": _seal("receipt", body)}


def _receipt_problem(receipt: Any, engagement_id: str) -> str | None:
    if not isinstance(receipt, dict) or set(receipt) != {*RECEIPT_FIELDS, "seal"}:
        return "the receipt is not in the expected format"
    expected = _seal("receipt", {field: receipt[field] for field in RECEIPT_FIELDS})
    if not hmac.compare_digest(expected.encode(), str(receipt["seal"]).encode()):
        return "the receipt does not match its seal"
    if receipt["engagement_id"] != engagement_id:
        return "the receipt belongs to a different engagement"
    return None
