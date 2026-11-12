"""FastAPI application factory: errors, request logging, authentication and routes."""

from __future__ import annotations

import hmac
import json
import logging
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from kyberlift import __version__
from kyberlift.api.config import Settings
from kyberlift.api.db import make_engine, make_session_factory

log = logging.getLogger("kyberlift.api")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _error(status: int, code: str, message: str, details: object = None) -> JSONResponse:
    body: dict[str, object] = {"error": {"code": code, "message": message}}
    if details is not None:
        body["error"]["details"] = details  # type: ignore[index]
    return JSONResponse(body, status_code=status)


def create_app(
    settings: Settings | None = None, github_transport: object | None = None, ai_transport: object | None = None
) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    sessions = make_session_factory(engine)
    app = FastAPI(
        title="Kyberlift API",
        version=__version__,
        description="Cryptographic discovery and post-quantum migration planning. Pre-release; not certified.",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.sessions = sessions
    app.state.github_transport = github_transport  # tests inject a fake GitHub here
    app.add_middleware(
        CORSMiddleware, allow_origins=list(settings.cors_origins), allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )  # fmt: skip

    @app.middleware("http")
    async def request_log(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request_id = uuid.uuid4().hex[:12]
        start = time.monotonic()
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        # Structured, and deliberately without query strings, bodies or headers (no secrets in logs).
        ms = round((time.monotonic() - start) * 1000, 1)
        record = {"request_id": request_id, "method": request.method, "path": request.url.path}
        log.info(json.dumps({**record, "status": response.status_code, "ms": ms}))
        return response

    @app.exception_handler(ApiError)
    async def api_error(_: Request, exc: ApiError) -> JSONResponse:
        return _error(exc.status, exc.code, exc.message)

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        return _error(exc.status_code, "http_error", str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = [{"field": ".".join(str(p) for p in e["loc"]), "message": e["msg"]} for e in exc.errors()]
        return _error(422, "validation_error", "The request is not valid.", details)

    @app.exception_handler(Exception)
    async def unexpected(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error")
        return _error(500, "internal_error", "Internal error. The details are in the server log.")

    def session() -> Iterator[Session]:
        with sessions() as s:
            yield s

    def actor(request: Request) -> str:
        """Authenticate the caller. Enforced on the server for every /api/v1 route except health."""
        if settings.api_token is None:
            return "local"
        supplied = request.headers.get("Authorization", "")
        if not supplied.startswith("Bearer ") or not hmac.compare_digest(
            supplied[7:].encode(), settings.api_token.encode()
        ):
            raise ApiError(401, "unauthorized", "A valid bearer token is required.")
        return "token"

    @app.get("/api/v1/health", tags=["system"])
    def health() -> dict[str, object]:
        try:
            with sessions() as s:
                s.execute(text("SELECT 1 FROM repositories LIMIT 1"))
            database = "ok"
        except Exception:  # noqa: BLE001 - reported, not raised
            database = "unavailable or not migrated (run: kyberlift db upgrade)"
        return {"status": "ok" if database == "ok" else "degraded", "version": __version__, "database": database,
                "authentication": "bearer token" if settings.api_token else "disabled (local single-user mode)",
                "approved_workspaces": len(settings.workspaces)}  # fmt: skip

    from kyberlift.api.routes import build_router

    app.include_router(build_router(settings, session, actor, github_transport, ai_transport), prefix="/api/v1")

    from kyberlift.api.github_webhook import build_webhook_router

    # Outside the bearer-token router: GitHub cannot send our token; the HMAC signature is the authentication.
    app.include_router(build_webhook_router(settings, sessions), prefix="/api/v1")

    # Serve the built dashboard (apps/web/dist) when it exists, so one process is enough locally.
    dist = web_dist()
    if dist is not None:
        index = dist / "index.html"

        @app.get("/{path:path}", include_in_schema=False)
        def dashboard(path: str) -> Response:
            if path.startswith("api/"):
                return _error(404, "not_found", "No such API route.")
            candidate = (dist / path).resolve()
            if path and candidate.is_file() and candidate.is_relative_to(dist):
                return FileResponse(candidate)
            return FileResponse(index, headers=SECURITY_HEADERS)  # single-page app: the client router takes over

    return app


SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def web_dist() -> Path | None:
    dist = Path(__file__).resolve().parents[3] / "apps" / "web" / "dist"
    return dist.resolve() if (dist / "index.html").is_file() else None
