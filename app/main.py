"""FastAPI application: engagement list, engagement detail and audit verification.

This module must not use `from __future__ import annotations`: DbSession is local to
create_app(), so FastAPI could not resolve it from a string annotation.
"""

import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import __version__, audit, engagements
from app.config import get_settings
from app.db import make_engine, make_session_factory, ping
from app.models import HUMAN_ROLES, Engagement

APP_DIR = Path(__file__).resolve().parent
EVENTS_SHOWN = 100
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
}

logger = logging.getLogger("proofchain")


def _is_cross_site(request: Request) -> bool:
    """True if a browser says this request came from another site (CSRF protection)."""
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None:
        return fetch_site not in ("same-origin", "none")
    origin = request.headers.get("origin")
    return origin is not None and urlsplit(origin).netloc != request.headers.get("host")


def create_app(engine: Engine | None = None) -> FastAPI:
    """Build the app. Tests pass their own engine; otherwise PROOFCHAIN_DATABASE_URL is used."""
    settings = get_settings()
    if engine is None:
        engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)
    templates = Jinja2Templates(directory=APP_DIR / "templates")

    app = FastAPI(title="ProofChain", version=__version__, docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")

    @app.middleware("http")
    async def protect(request: Request, call_next) -> Response:
        if request.method not in ("GET", "HEAD", "OPTIONS") and _is_cross_site(request):
            response: Response = JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        else:
            response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    def error_response(request: Request, status: int, title: str, message: str) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": message}, status_code=status)
        return templates.TemplateResponse(
            request, "error.html", {"title": title, "message": message}, status_code=status
        )

    @app.exception_handler(StarletteHTTPException)
    def on_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        title = "Page not found" if exc.status_code == 404 else "Request could not be completed"
        message = "There is nothing at this address." if exc.detail == "Not Found" else exc.detail
        return error_response(request, exc.status_code, title, message)

    @app.exception_handler(SQLAlchemyError)
    def on_database_error(request: Request, exc: SQLAlchemyError) -> Response:
        logger.error("database error on %s %s", request.method, request.url.path, exc_info=exc)
        return error_response(
            request,
            503,
            "Database unavailable",
            "ProofChain could not complete this request because of a database problem. "
            "Check that MySQL is running and migrations are applied, then try again.",
        )

    def get_session() -> Iterator[Session]:
        # Closing without a commit rolls back, so only routes that commit explicitly can write.
        with factory() as session:
            yield session

    DbSession = Annotated[Session, Depends(get_session)]

    def get_engagement(slug: str, db: DbSession) -> Engagement:
        engagement = engagements.get_by_slug(db, slug)
        if engagement is None:
            raise HTTPException(404, "This engagement does not exist.")
        return engagement

    CurrentEngagement = Annotated[Engagement, Depends(get_engagement)]

    def home_page(
        request: Request,
        db: Session,
        form: dict[str, Any] | None = None,
        errors: dict[str, str] | None = None,
    ) -> HTMLResponse:
        context = {
            "title": "Engagements",
            "engagements": engagements.list_engagements(db),
            "roles": HUMAN_ROLES,
            "form": form or {},
            "errors": errors or {},
        }
        return templates.TemplateResponse(
            request, "home.html", context, status_code=422 if errors else 200
        )

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        ok = ping(engine)
        return JSONResponse(
            {"status": "ok" if ok else "degraded", "database": ok}, status_code=200 if ok else 503
        )

    @app.get("/")
    def home(request: Request, db: DbSession) -> HTMLResponse:
        return home_page(request, db)

    @app.post("/engagements")
    def create(
        request: Request,
        db: DbSession,
        name: Annotated[str, Form()] = "",
        client_name: Annotated[str, Form()] = "",
        period_start: Annotated[str, Form()] = "",
        period_end: Annotated[str, Form()] = "",
        actor: Annotated[str, Form()] = "",
        actor_role: Annotated[str, Form()] = "",
    ) -> Response:
        form = {
            "name": name,
            "client_name": client_name,
            "period_start": period_start,
            "period_end": period_end,
            "actor": actor,
            "actor_role": actor_role,
        }
        try:
            engagement = engagements.create_engagement(db, **form)
        except engagements.ValidationError as exc:
            return home_page(request, db, form, exc.errors)
        db.commit()
        return RedirectResponse(f"/engagements/{engagement.slug}", status_code=303)

    @app.get("/engagements/{slug}")
    def detail(request: Request, engagement: CurrentEngagement, db: DbSession) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "engagement.html",
            {
                "title": engagement.name,
                "engagement": engagement,
                "verification": audit.verify_chain(db, engagement.id),
                "events": audit.recent_events(db, engagement.id, EVENTS_SHOWN),
                "events_shown": EVENTS_SHOWN,
            },
        )

    @app.get("/engagements/{slug}/receipt")
    def receipt(engagement: CurrentEngagement, db: DbSession) -> JSONResponse:
        try:
            body = audit.issue_receipt(db, engagement.id)
        except audit.AuditError as exc:
            raise HTTPException(409, f"{str(exc).capitalize()}.") from exc
        filename = f"{engagement.slug}-receipt-{body['event_count']}.json"
        return JSONResponse(body, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    @app.get("/api/engagements")
    def api_list(db: DbSession) -> list[dict[str, str]]:
        return [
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

    @app.get("/api/engagements/{slug}/audit/verify")
    def api_verify(engagement: CurrentEngagement, db: DbSession) -> dict[str, Any]:
        return audit.verify_chain(db, engagement.id).as_dict()

    return app
