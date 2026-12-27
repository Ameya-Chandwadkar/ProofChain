"""Engagement lifecycle: creation, lookup and listing. Every change is audited."""

import datetime as dt
import re
import unicodedata
import uuid
from collections.abc import Mapping

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.models import HUMAN_ROLES, Engagement

SLUG_ATTEMPTS = 5


class ValidationError(ValueError):
    """Input rejected before any write. `errors` maps each field to a user-safe message."""

    def __init__(self, errors: Mapping[str, str]):
        self.errors = dict(errors)
        super().__init__("; ".join(self.errors.values()))


def slugify(value: str) -> str:
    ascii_text = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", ascii_text.lower()).strip("-")[:48].strip("-") or "engagement"


def _free_slug(session: Session, name: str) -> str:
    base = slugify(name)
    if session.scalar(select(Engagement.id).where(Engagement.slug == base)) is None:
        return base
    return f"{base}-{uuid.uuid4().hex[:6]}"


def create_engagement(
    session: Session,
    *,
    name: str,
    client_name: str,
    period_start: str,
    period_end: str,
    actor: str,
    actor_role: str,
) -> Engagement:
    """Validate and create an engagement with its first audit event. The caller commits."""
    errors: dict[str, str] = {}

    def clean_text(field: str, label: str, value: str, max_length: int) -> str:
        cleaned = unicodedata.normalize("NFC", value).strip()
        if not cleaned:
            errors[field] = f"{label} is required"
        elif len(cleaned) > max_length:
            errors[field] = f"{label} must be at most {max_length} characters"
        elif any(unicodedata.category(ch) in ("Cc", "Cs") for ch in cleaned):
            errors[field] = f"{label} contains characters that are not allowed"
        return cleaned

    def clean_date(field: str, label: str, value: str) -> dt.date | None:
        try:
            return dt.datetime.strptime(value.strip(), "%Y-%m-%d").date()
        except ValueError:
            errors[field] = f"{label} must be a valid date (YYYY-MM-DD)"
            return None

    name = clean_text("name", "Engagement name", name, 200)
    client_name = clean_text("client_name", "Client name", client_name, 200)
    actor = clean_text("actor", "Your name", actor, 128)
    start = clean_date("period_start", "Period start", period_start)
    end = clean_date("period_end", "Period end", period_end)
    if start and end and end < start:
        errors["period_end"] = "Period end must be on or after period start"
    if actor_role not in HUMAN_ROLES:
        errors["actor_role"] = f"Role must be one of: {', '.join(HUMAN_ROLES)}"
    if errors:
        raise ValidationError(errors)

    duplicate = select(Engagement.id).where(
        Engagement.name == name, Engagement.client_name == client_name
    )
    if session.scalar(duplicate.limit(1)) is not None:
        raise ValidationError({"name": "This client already has an engagement with this name"})

    for attempt in range(1, SLUG_ATTEMPTS + 1):
        engagement = Engagement(
            id=str(uuid.uuid4()),
            slug=_free_slug(session, name) if attempt == 1 else f"{slugify(name)}-{uuid.uuid4().hex[:6]}",
            name=name,
            client_name=client_name,
            period_start=start,
            period_end=end,
            status="active",
            created_by=actor,
            created_at=audit.utc_now(),
        )
        try:
            with session.begin_nested():
                session.add(engagement)
            break
        except IntegrityError:
            # Another request took the slug between the check and the insert.
            if attempt == SLUG_ATTEMPTS:
                raise

    audit.open_chain(session, engagement.id)
    audit.append_event(
        session,
        engagement_id=engagement.id,
        event_type=audit.CREATED_EVENT,
        actor=actor,
        actor_role=actor_role,
        payload={
            "name": name,
            "slug": engagement.slug,
            "client_name": client_name,
            "period_start": start.isoformat(),
            "period_end": end.isoformat(),
        },
    )
    return engagement


def get_by_slug(session: Session, slug: str) -> Engagement | None:
    return session.scalar(select(Engagement).where(Engagement.slug == slug))


def list_engagements(session: Session) -> list[Engagement]:
    return list(session.scalars(select(Engagement).order_by(Engagement.created_at.desc(), Engagement.id)))
