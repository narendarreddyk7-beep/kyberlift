"""FastAPI application factory: errors, request logging, authentication and routes."""

from __future__ import annotations

import hmac
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from kyberlift import __version__
from kyberlift.api import job_handlers  # noqa: F401  (importing registers the job handlers)
from kyberlift.api.auth import (
    COOKIE,
    CSRF_HEADER,
    LoginThrottle,
    Principal,
    Role,
    accounts_exist,
    authenticate,
    end_session,
    principal_for_session,
    start_session,
)
from kyberlift.api.config import Settings
from kyberlift.api.db import make_engine, make_session_factory
from kyberlift.api.jobs import JobContext, Worker, recover_interrupted
from kyberlift.api.models import AuditEvent

log = logging.getLogger("kyberlift.api")
MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_WEBHOOK_BYTES = 5 * 1024 * 1024


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


def _too_large(request: Request) -> bool:
    limit = MAX_WEBHOOK_BYTES if request.url.path == "/api/v1/github/webhook" else MAX_REQUEST_BYTES
    try:
        return int(request.headers.get("content-length") or 0) > limit
    except ValueError:
        return True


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
    # Slow work runs in a worker thread, not in the request. Tests drive it with run_once().
    worker = Worker(sessions, JobContext(settings=settings), kinds=settings.worker_kinds)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if settings.run_worker:
            interrupted = recover_interrupted(sessions, worker.name)
            if interrupted:
                log.warning("failed %d job(s) left running by a previous process", interrupted)
            worker.start()
        try:
            yield
        finally:
            worker.stop()

    app = FastAPI(
        lifespan=lifespan,
        title="Kyberlift API",
        version=__version__,
        description="Cryptographic discovery and post-quantum migration planning. Pre-release; not certified.",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.sessions = sessions
    app.state.github_transport = github_transport  # tests inject a fake GitHub here
    app.state.worker = worker
    app.add_middleware(
        CORSMiddleware, allow_origins=list(settings.cors_origins), allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", CSRF_HEADER], allow_credentials=True,
    )  # fmt: skip
    throttle = LoginThrottle()
    allowed_hosts = {h.lower().strip("[]") for h in settings.allowed_hosts}

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request_id = uuid.uuid4().hex[:12]
        start = time.monotonic()
        host = (request.url.hostname or "").lower().strip("[]")
        if "*" not in allowed_hosts and host not in allowed_hosts:
            # A browser tricked into calling this server under another name (DNS rebinding) stops here.
            response: Response = _error(
                400, "host_not_allowed", "This host name is not allowed (KYBERLIFT_ALLOWED_HOSTS)."
            )
        elif request.method in {"POST", "PUT", "PATCH"} and "content-length" not in request.headers:
            # Without a declared length (chunked uploads) the size limit below could not be enforced.
            response = _error(411, "length_required", "Send the request body with a Content-Length header.")
        elif _too_large(request):
            response = _error(413, "payload_too_large", "The request body is too large.")
        else:
            response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            response.headers.setdefault("X-Frame-Options", "DENY")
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

    def bearer_ok(request: Request) -> bool:
        supplied = request.headers.get("Authorization", "")
        return (
            bool(settings.api_token)
            and supplied.startswith("Bearer ")
            and hmac.compare_digest(supplied[7:].encode(), str(settings.api_token).encode())
        )

    def identify(request: Request, db: Session) -> Principal | None:
        if bearer_ok(request):
            return Principal(name="token", mode="token", role=Role.ADMIN)
        cookie = request.cookies.get(COOKIE)
        if cookie:
            p = principal_for_session(db, cookie)
            if p is not None:
                return p
        if settings.api_token is None and not accounts_exist(db):
            return Principal(name="local", mode="local", role=Role.ADMIN)
        return None

    def actor(request: Request) -> Principal:
        """Authenticate the caller and block cross-site writes. Enforced for every /api/v1 route except
        health, the auth endpoints and the signed GitHub webhook."""
        with sessions() as db:
            principal = identify(request, db)
        if principal is None:
            raise ApiError(401, "unauthorized", "Sign in, or send a valid bearer token.")
        if (
            request.method not in {"GET", "HEAD", "OPTIONS"}
            and principal.mode != "token"
            and not request.headers.get(CSRF_HEADER)
        ):
            # Browsers cannot add this header to cross-site requests without a CORS preflight, which is refused.
            raise ApiError(
                403, "missing_request_header", f"State-changing requests must send the {CSRF_HEADER} header."
            )
        return principal

    def auth_mode(db: Session) -> str:
        if accounts_exist(db):
            return "accounts"
        return "token" if settings.api_token else "local"

    @app.get("/api/v1/auth/me", tags=["auth"])
    def me(request: Request) -> dict[str, object]:
        with sessions() as db:
            p = identify(request, db)
            mode = auth_mode(db)
        if p is None:
            return {"authenticated": False, "mode": mode}
        return {"authenticated": True, "mode": p.mode, "name": p.name, "role": p.role.label,
                "repositories": {k: v.label for k, v in p.grants.items()}}  # fmt: skip

    @app.post("/api/v1/auth/login", tags=["auth"])
    def login(body: LoginIn, request: Request) -> JSONResponse:
        if not request.headers.get(CSRF_HEADER):
            raise ApiError(403, "missing_request_header", f"Login requests must send the {CSRF_HEADER} header.")
        key = f"{body.username.strip().lower()}|{request.client.host if request.client else ''}"
        if throttle.blocked(key):
            raise ApiError(
                429, "too_many_attempts", "Too many failed sign-in attempts. Wait five minutes and try again."
            )
        with sessions() as db:
            user = authenticate(db, body.username, body.password)
            if user is None:
                throttle.fail(key)
                raise ApiError(
                    401, "invalid_credentials", "The username or password is wrong, or the account is disabled."
                )
            throttle.clear(key)
            token = start_session(db, user, settings.session_hours)
            db.add(
                AuditEvent(actor=user.username, action="auth.login", entity_type="user", entity_id=user.id, detail={})
            )
            db.commit()
            response = JSONResponse({"authenticated": True, "name": user.username, "role": user.role})
        response.set_cookie(COOKIE, token, max_age=settings.session_hours * 3600, httponly=True, samesite="strict",
                            secure=settings.cookie_secure, path="/")  # fmt: skip
        return response

    @app.post("/api/v1/auth/logout", tags=["auth"])
    def logout(request: Request) -> JSONResponse:
        token = request.cookies.get(COOKIE)
        if token:
            with sessions() as db:
                end_session(db, token)
                db.commit()
        response = JSONResponse({"authenticated": False})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.get("/api/v1/health", tags=["system"])
    def health() -> dict[str, object]:
        auth_label = "unknown"
        try:
            with sessions() as s:
                s.execute(text("SELECT 1 FROM repositories LIMIT 1"))
                auth_label = {
                    "accounts": "accounts",
                    "token": "bearer token",
                    "local": "disabled (local single-user mode)",
                }[auth_mode(s)]
            database = "ok"
        except Exception:  # noqa: BLE001 - reported, not raised
            database = "unavailable or not migrated (run: kyberlift db upgrade)"
        return {"status": "ok" if database == "ok" else "degraded", "version": __version__, "database": database,
                "authentication": auth_label,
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
