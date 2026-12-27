"""FastAPI application: engagement list, engagement detail with audit verification.

Note: this module deliberately does not use `from __future__ import annotations`. FastAPI
resolves dependency annotations at runtime, and the DbSession alias is defined inside
create_app(), so string annotations would fail to resolve and surface as 422 errors.
"""

from collections.abc import Iterator
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app import audit, engagements
from app.config import get_settings
from app.db import make_engine, make_session_factory, ping, session_scope
from app.models import ACTOR_ROLES

APP_DIR = Path(__file__).resolve().parent
EVENTS_SHOWN = 100


def create_app(engine: Engine | None = None) -> FastAPI:
    """Build the app. Tests pass their own engine; production uses PROOFCHAIN_DATABASE_URL."""
    if engine is None:
        engine = make_engine(get_settings().database_url)
    factory: sessionmaker[Session] = make_session_factory(engine)

    app = FastAPI(title="ProofChain", version="0.1.0", docs_url=None, redoc_url=None)
    app.state.engine = engine
    app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")
    templates = Jinja2Templates(directory=APP_DIR / "templates")

    def get_session() -> Iterator[Session]:
        yield from session_scope(factory)

    DbSession = Annotated[Session, Depends(get_session)]

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        db_ok = ping(engine)
        return JSONResponse({"status": "ok" if db_ok else "degraded", "database": db_ok},
                            status_code=200 if db_ok else 503)

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request, db: DbSession, error: str | None = None) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "home.html",
            {
                "engagements": engagements.list_engagements(db),
                "roles": ACTOR_ROLES,
                "error": error,
                "title": "Engagements",
            },
        )

    @app.post("/engagements")
    def create(
        db: DbSession,
        name: Annotated[str, Form()] = "",
        client_name: Annotated[str, Form()] = "",
        period_start: Annotated[str, Form()] = "",
        period_end: Annotated[str, Form()] = "",
        actor: Annotated[str, Form()] = "",
        actor_role: Annotated[str, Form()] = "associate",
    ) -> RedirectResponse:
        try:
            engagement = engagements.create_engagement(
                db,
                name=name,
                client_name=client_name,
                period_start=period_start,
                period_end=period_end,
                actor=actor,
                actor_role=actor_role,
            )
            db.commit()
        except (engagements.ValidationError, audit.AuditError) as exc:
            # Discard any partial writes so an engagement never exists without its audit event.
            db.rollback()
            return RedirectResponse(f"/?error={quote(str(exc))}", status_code=303)
        return RedirectResponse(f"/engagements/{engagement.slug}", status_code=303)

    @app.get("/engagements/{slug}", response_class=HTMLResponse)
    def detail(request: Request, slug: str, db: DbSession) -> HTMLResponse:
        engagement = engagements.get_by_slug(db, slug)
        if engagement is None:
            return templates.TemplateResponse(
                request, "not_found.html", {"title": "Not found", "slug": slug}, status_code=404
            )
        events = audit.list_events(db, engagement.id)
        verification = audit.verify_chain(db, engagement.id)
        return templates.TemplateResponse(
            request,
            "engagement.html",
            {
                "title": engagement.name,
                "engagement": engagement,
                "events": list(reversed(events))[:EVENTS_SHOWN],
                "total_events": len(events),
                "verification": verification,
            },
        )

    @app.get("/api/engagements")
    def api_list(db: DbSession) -> JSONResponse:
        return JSONResponse(
            [
                {
                    "slug": e.slug,
                    "name": e.name,
                    "client_name": e.client_name,
                    "period_start": e.period_start.isoformat(),
                    "period_end": e.period_end.isoformat(),
                    "status": e.status,
                }
                for e in engagements.list_engagements(db)
            ]
        )

    @app.get("/api/engagements/{slug}/audit/verify")
    def api_verify(slug: str, db: DbSession) -> JSONResponse:
        engagement = engagements.get_by_slug(db, slug)
        if engagement is None:
            return JSONResponse({"detail": "engagement not found"}, status_code=404)
        return JSONResponse(audit.verify_chain(db, engagement.id).as_dict())

    return app
