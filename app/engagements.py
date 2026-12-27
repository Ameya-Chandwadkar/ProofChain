"""Engagement lifecycle: creation, lookup and listing. Every change is audited."""

from __future__ import annotations

import datetime as dt
import re
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.models import ACTOR_ROLES, Engagement


class ValidationError(ValueError):
    """Input rejected before it reaches the database. Message is safe to show users."""


_SLUG_RE = re.compile(r"[^a-z0-9]+")
MAX_NAME = 200


def slugify(text: str) -> str:
    slug = _SLUG_RE.sub("-", text.lower()).strip("-")
    return slug[:56] or "engagement"


def _clean_text(label: str, value: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValidationError(f"{label} is required")
    if len(cleaned) > MAX_NAME:
        raise ValidationError(f"{label} must be at most {MAX_NAME} characters")
    return cleaned


def _parse_date(label: str, value: str | dt.date) -> dt.date:
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat((value or "").strip())
    except ValueError as exc:
        raise ValidationError(f"{label} must be a valid date (YYYY-MM-DD)") from exc


def create_engagement(
    session: Session,
    *,
    name: str,
    client_name: str,
    period_start: str | dt.date,
    period_end: str | dt.date,
    actor: str,
    actor_role: str,
) -> Engagement:
    name = _clean_text("Engagement name", name)
    client_name = _clean_text("Client name", client_name)
    actor = _clean_text("Actor", actor)
    start = _parse_date("Period start", period_start)
    end = _parse_date("Period end", period_end)
    if end < start:
        raise ValidationError("Period end must be on or after period start")
    if actor_role not in ACTOR_ROLES:
        raise ValidationError(f"Role must be one of: {', '.join(ACTOR_ROLES)}")

    slug = slugify(name)
    if session.execute(select(Engagement.id).where(Engagement.slug == slug)).first():
        raise ValidationError(f"An engagement with a similar name already exists (slug '{slug}')")

    engagement = Engagement(
        id=str(uuid.uuid4()),
        slug=slug,
        name=name,
        client_name=client_name,
        period_start=start,
        period_end=end,
        status="active",
        created_by=actor,
        created_at=audit.utc_now(),
    )
    session.add(engagement)
    session.flush()

    audit.append_event(
        session,
        engagement_id=engagement.id,
        event_type="engagement.created",
        actor=actor,
        actor_role=actor_role,
        payload={
            "name": name,
            "client_name": client_name,
            "period_start": start.isoformat(),
            "period_end": end.isoformat(),
        },
    )
    return engagement


def get_by_slug(session: Session, slug: str) -> Engagement | None:
    return session.execute(select(Engagement).where(Engagement.slug == slug)).scalar_one_or_none()


def list_engagements(session: Session) -> list[Engagement]:
    return list(session.execute(select(Engagement).order_by(Engagement.created_at.desc())).scalars())
