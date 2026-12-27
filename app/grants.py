"""Database privileges of the runtime account.

The web app connects as an account that cannot alter history: it has no UPDATE, DELETE,
DROP or TRIGGER right on audit_events, and cannot edit an engagement once created.
Every new table must be listed here; anything unlisted is unreachable from the app.
"""

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

RUNTIME_PRIVILEGES: dict[str, str] = {
    "alembic_version": "SELECT",
    "engagements": "SELECT, INSERT",
    "audit_events": "SELECT, INSERT",
    "audit_heads": "SELECT, INSERT, UPDATE",
}


def apply_runtime_grants(owner_url: str, runtime_url: str) -> None:
    runtime = make_url(runtime_url)
    engine = create_engine(owner_url)
    try:
        with engine.begin() as conn:
            for table, privileges in RUNTIME_PRIVILEGES.items():
                conn.execute(
                    text(f"GRANT {privileges} ON `{runtime.database}`.`{table}` TO '{runtime.username}'@'%'")
                )
    finally:
        engine.dispose()
