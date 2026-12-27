"""Database engine and session management for MySQL (InnoDB, utf8mb4)."""

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Declarative base shared by all ProofChain models and Alembic migrations."""


def make_engine(url: str) -> Engine:
    # REPEATABLE READ is relied on: verify_chain() needs all its reads to share one snapshot.
    engine = create_engine(
        url,
        pool_pre_ping=True,
        pool_recycle=1800,
        isolation_level="REPEATABLE READ",
        connect_args={"connect_timeout": 5},
    )

    @event.listens_for(engine, "connect")
    def _set_session_defaults(dbapi_connection, _record):
        with dbapi_connection.cursor() as cursor:
            # Strict modes so MySQL rejects bad data instead of silently coercing it.
            cursor.execute(
                "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,ONLY_FULL_GROUP_BY'"
            )
            cursor.execute("SET SESSION time_zone = '+00:00'")

    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def ping(engine: Engine) -> bool:
    """True if the database answers and has been migrated."""
    try:
        with engine.connect() as conn:
            return conn.execute(text("SELECT version_num FROM alembic_version")).scalar() is not None
    except SQLAlchemyError:
        return False
