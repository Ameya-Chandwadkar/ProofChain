"""Command-line tools. Run from the project root:

    python -m app.cli init                         create .env with random secrets
    python -m app.cli migrate                      apply migrations and runtime privileges
    python -m app.cli list                         list engagements
    python -m app.cli receipt <slug> <file>        save a sealed receipt of an audit trail
    python -m app.cli verify-audit <slug> [--receipt <file>]
"""

import argparse
import json
import secrets
import sys
from pathlib import Path

from pydantic import ValidationError as SettingsError
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from app import audit, engagements
from app.config import PROJECT_ROOT, get_settings
from app.db import make_engine, make_session_factory

ENV_FILE = PROJECT_ROOT / ".env"


def _fail(message: str, code: int = 2) -> int:
    print(message, file=sys.stderr)
    return code


def init_env(path: Path = ENV_FILE) -> int:
    owner, runtime, root, key = (secrets.token_hex(24) for _ in range(4))
    content = (
        f"MYSQL_ROOT_PASSWORD={root}\n"
        f"PROOFCHAIN_DB_PASSWORD={owner}\n"
        f"PROOFCHAIN_APP_PASSWORD={runtime}\n"
        f"PROOFCHAIN_OWNER_DATABASE_URL=mysql+pymysql://proofchain:{owner}@127.0.0.1:3307/proofchain\n"
        f"PROOFCHAIN_DATABASE_URL=mysql+pymysql://proofchain_app:{runtime}@127.0.0.1:3307/proofchain\n"
        f"PROOFCHAIN_AUDIT_KEY={key}\n"
    )
    try:
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    except FileExistsError:
        return _fail(f"{path} already exists; leaving it unchanged.")
    print(f"Created {path}. Back up PROOFCHAIN_AUDIT_KEY: without it, audit trails cannot be verified.")
    return 0


def migrate(owner_url: str, runtime_url: str, revision: str = "head") -> None:
    from alembic import command
    from alembic.config import Config

    from app.grants import apply_runtime_grants

    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "migrations"))
    cfg.attributes["database_url"] = owner_url
    command.upgrade(cfg, revision)
    if revision == "head":
        apply_runtime_grants(owner_url, runtime_url)


def _with_engagement(slug: str, action) -> int:
    engine = make_engine(get_settings().database_url)
    try:
        with make_session_factory(engine)() as session:
            engagement = engagements.get_by_slug(session, slug)
            if engagement is None:
                return _fail(f"No engagement with slug '{slug}'.")
            return action(session, engagement)
    finally:
        engine.dispose()


def _verify(slug: str, receipt_path: Path | None) -> int:
    receipt = None
    if receipt_path is not None:
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return _fail(f"Cannot read receipt: {exc}")

    def action(session, engagement) -> int:
        result = audit.verify_chain(session, engagement.id, receipt)
        if not result.ok:
            where = f" at event {result.first_broken_seq}" if result.first_broken_seq else ""
            return _fail(f"INTEGRITY CHECK FAILED for '{slug}'{where}: {result.reason}.", 1)
        extra = " and the receipt matches" if receipt is not None else ""
        print(f"OK: {result.events_checked} audit events verified for '{slug}'{extra}.")
        return 0

    return _with_engagement(slug, action)


def _receipt(slug: str, path: Path) -> int:
    def action(session, engagement) -> int:
        try:
            receipt = audit.issue_receipt(session, engagement.id)
        except audit.AuditError as exc:
            return _fail(str(exc), 1)
        try:
            with path.open("x", encoding="utf-8") as handle:
                json.dump(receipt, handle, indent=2)
        except OSError as exc:
            return _fail(f"Cannot write receipt: {exc}")
        print(f"Receipt for {receipt['event_count']} events saved to {path}.")
        return 0

    return _with_engagement(slug, action)


def _list() -> int:
    engine = make_engine(get_settings().database_url)
    try:
        with make_session_factory(engine)() as session:
            rows = engagements.list_engagements(session)
    finally:
        engine.dispose()
    for e in rows:
        print(f"{e.slug}\t{e.name}\t{e.client_name}\t{e.period_start}..{e.period_end}")
    if not rows:
        print("No engagements.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proofchain")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create .env with random secrets")
    sub.add_parser("migrate", help="apply database migrations and runtime privileges")
    sub.add_parser("list", help="list engagements")
    receipt = sub.add_parser("receipt", help="save a sealed receipt of an engagement's audit trail")
    receipt.add_argument("slug")
    receipt.add_argument("file", type=Path)
    verify = sub.add_parser("verify-audit", help="verify an engagement's audit trail")
    verify.add_argument("slug")
    verify.add_argument("--receipt", type=Path, help="also check against an earlier receipt")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "init":
            return init_env()
        if args.cmd == "migrate":
            settings = get_settings()
            migrate(settings.owner_database_url, settings.database_url)
            print(f"Database '{make_url(settings.database_url).database}' is at the latest migration.")
            return 0
        if args.cmd == "list":
            return _list()
        if args.cmd == "receipt":
            return _receipt(args.slug, args.file)
        return _verify(args.slug, args.receipt)
    except SettingsError as exc:
        missing = ", ".join("PROOFCHAIN_" + str(e["loc"][0]).upper() for e in exc.errors())
        return _fail(f"Missing or invalid settings: {missing}. See .env.example.")
    except SQLAlchemyError as exc:
        detail = getattr(exc, "orig", None) or type(exc).__name__
        return _fail(f"Database error: {detail}. Is MySQL running and migrated?")


if __name__ == "__main__":
    raise SystemExit(main())
