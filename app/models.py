"""ORM models for Part 1: engagements and the hash-chained audit log.

Schema changes go through Alembic migrations in migrations/versions/.
Every later business table will carry engagement_id so data never crosses engagements.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.mysql import DATETIME
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base

ENGAGEMENT_STATUSES = ("active", "archived")
ACTOR_ROLES = ("associate", "manager", "partner", "system")
GENESIS_HASH = "0" * 64


class Engagement(Base):
    __tablename__ = "engagements"
    __table_args__ = (
        CheckConstraint("status IN ('active','archived')", name="ck_engagements_status"),
        CheckConstraint("period_end >= period_start", name="ck_engagements_period"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4", "mysql_collate": "utf8mb4_0900_ai_ci"},
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    client_name: Mapped[str] = mapped_column(String(200), nullable=False)
    period_start: Mapped[dt.date] = mapped_column(Date, nullable=False)
    period_end: Mapped[dt.date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DATETIME(fsp=6), nullable=False)


class AuditEvent(Base):
    """Append-only, hash-chained log of every engagement action.

    Each row stores the hash of the previous row in the same engagement (prev_hash)
    and its own hash (row_hash). MySQL triggers (created in migration 0001) reject
    UPDATE and DELETE, and verify_chain() recomputes every hash to detect tampering
    that bypasses the triggers.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint("engagement_id", "seq", name="uq_audit_engagement_seq"),
        CheckConstraint("seq >= 1", name="ck_audit_seq_positive"),
        CheckConstraint(
            "actor_role IN ('associate','manager','partner','system')",
            name="ck_audit_actor_role",
        ),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4", "mysql_collate": "utf8mb4_0900_ai_ci"},
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="RESTRICT"), nullable=False
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[str] = mapped_column(Text, nullable=False)  # canonical JSON text, hashed as stored
    created_at: Mapped[dt.datetime] = mapped_column(DATETIME(fsp=6), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False)
