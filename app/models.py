"""ORM models: engagements and the sealed, hash-chained audit log.

Schema changes go through Alembic migrations in migrations/versions/. A test fails if
these models and the migrations drift apart. Every business table carries engagement_id
so data never crosses engagements.
"""

import datetime as dt

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.mysql import DATETIME
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base

HUMAN_ROLES = ("associate", "manager", "partner")
ACTOR_ROLES = (*HUMAN_ROLES, "system")
GENESIS_HASH = "0" * 64

INNODB = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4", "mysql_collate": "utf8mb4_0900_ai_ci"}


class Engagement(Base):
    __tablename__ = "engagements"
    __table_args__ = (
        CheckConstraint("status IN ('active','archived')", name="ck_engagements_status"),
        CheckConstraint("period_end >= period_start", name="ck_engagements_period"),
        INNODB,
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    client_name: Mapped[str] = mapped_column(String(200))
    period_start: Mapped[dt.date] = mapped_column(Date)
    period_end: Mapped[dt.date] = mapped_column(Date)
    status: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[dt.datetime] = mapped_column(DATETIME(fsp=6))


class AuditEvent(Base):
    """One append-only audit event. See app/audit.py for how rows are linked and sealed."""

    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint("engagement_id", "seq", name="uq_audit_engagement_seq"),
        CheckConstraint("seq >= 1", name="ck_audit_seq_positive"),
        CheckConstraint(
            "actor_role IN ('associate','manager','partner','system')",
            name="ck_audit_actor_role",
        ),
        Index("ix_audit_events_created_at", "created_at"),
        INNODB,
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="RESTRICT", name="fk_audit_engagement")
    )
    seq: Mapped[int] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(String(64))
    actor: Mapped[str] = mapped_column(String(128))
    actor_role: Mapped[str] = mapped_column(String(32))
    payload: Mapped[str] = mapped_column(Text)  # canonical JSON text, sealed exactly as stored
    created_at: Mapped[dt.datetime] = mapped_column(DATETIME(fsp=6))
    prev_hash: Mapped[str] = mapped_column(String(64))
    row_hash: Mapped[str] = mapped_column(String(64))


class AuditHead(Base):
    """Sealed length and tip of each engagement's chain, so missing events are detectable."""

    __tablename__ = "audit_heads"
    __table_args__ = (INNODB,)

    engagement_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("engagements.id", ondelete="RESTRICT", name="fk_audit_head_engagement"),
        primary_key=True,
    )
    event_count: Mapped[int] = mapped_column(Integer)
    head_hash: Mapped[str] = mapped_column(String(64))
    seal: Mapped[str] = mapped_column(String(64))
