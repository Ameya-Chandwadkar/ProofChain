"""Command-line tools. Run from the project root:

    python -m app.cli migrate
    python -m app.cli list
    python -m app.cli verify-audit <engagement-slug>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config

from app import audit, engagements
from app.config import get_settings
from app.db import make_engine, make_session_factory

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _migrate() -> int:
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "migrations"))
    command.upgrade(cfg, "head")
    print("Database is at the latest migration.")
    return 0


def _factory():
    return make_session_factory(make_engine(get_settings().database_url))


def _list() -> int:
    with _factory()() as session:
        rows = engagements.list_engagements(session)
        if not rows:
            print("No engagements.")
        for e in rows:
            print(f"{e.slug}\t{e.name}\t{e.client_name}\t{e.period_start}..{e.period_end}")
    return 0


def _verify(slug: str) -> int:
    with _factory()() as session:
        engagement = engagements.get_by_slug(session, slug)
        if engagement is None:
            print(f"No engagement with slug '{slug}'.", file=sys.stderr)
            return 2
        result = audit.verify_chain(session, engagement.id)
    if result.ok:
        print(f"OK: {result.events_checked} audit events verified for '{slug}'.")
        return 0
    print(
        f"TAMPERING DETECTED in '{slug}': first broken event seq {result.first_broken_seq}. {result.reason}",
        file=sys.stderr,
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proofchain")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="apply database migrations")
    sub.add_parser("list", help="list engagements")
    verify = sub.add_parser("verify-audit", help="recompute an engagement's audit hash chain")
    verify.add_argument("slug")
    args = parser.parse_args(argv)

    if args.cmd == "migrate":
        return _migrate()
    if args.cmd == "list":
        return _list()
    return _verify(args.slug)


if __name__ == "__main__":
    raise SystemExit(main())
