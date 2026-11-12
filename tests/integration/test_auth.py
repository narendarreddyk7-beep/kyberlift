"""Authentication, per-repository roles and the request protections in front of the API."""

import shutil
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from kyberlift.api.app import create_app
from kyberlift.api.auth import (
    COOKIE,
    CSRF_HEADER,
    Role,
    create_user,
    find_user,
    grant,
    hash_password,
    verify_password,
)
from kyberlift.api.config import Settings
from kyberlift.api.db import make_engine, make_session_factory, upgrade
from kyberlift.api.models import AuditEvent, UserSession
from sqlalchemy import select

from ..conftest import EXAMPLES, api_client

V1 = "/api/v1"
PASSWORD = "correct horse battery"


@pytest.fixture
def env(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    for name in ["classical-tls", "symmetric-only"]:
        shutil.copytree(EXAMPLES / name, ws / name)
    url = f"sqlite:///{tmp_path / 'auth.db'}"
    upgrade(url)
    settings = Settings(database_url=url, workspaces=(ws.resolve(),))
    app = create_app(settings)
    db = make_session_factory(make_engine(url))
    return app, ws, db


def users(db, *specs):
    """specs: (username, role). The first must be an admin."""
    with db() as s:
        for name, role in specs:
            create_user(s, name, PASSWORD, Role.parse(role))
        s.commit()


def signed_in(app, username):
    c = api_client(app)
    r = c.post(f"{V1}/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def setup_two_repos(app, db):
    """Local mode registers two repositories, then accounts are created (which ends local mode)."""
    local = api_client(app)
    ws = app.state.settings.workspaces[0]
    a = local.post(f"{V1}/repositories", json={"name": "a", "path": str(ws / "classical-tls")}).json()["id"]
    b = local.post(f"{V1}/repositories", json={"name": "b", "path": str(ws / "symmetric-only")}).json()["id"]
    sa = local.post(f"{V1}/scans", json={"repository_id": a}).json()["id"]
    sb = local.post(f"{V1}/scans", json={"repository_id": b}).json()["id"]
    users(db, ("root", "admin"), ("vera", "viewer"), ("otto", "operator"), ("ivy", "viewer"))
    with db() as s:
        grant(s, find_user(s, "vera"), a, Role.VIEWER)
        grant(s, find_user(s, "otto"), a, Role.OPERATOR)
        grant(s, find_user(s, "ivy"), a, Role.OPERATOR)  # capped at her own role: viewer
        s.commit()
    return a, b, sa, sb


# ---- passwords -------------------------------------------------------------------


def test_password_hashing():
    h = hash_password(PASSWORD)
    assert h.startswith("scrypt$16384$8$5$") and PASSWORD not in h
    assert verify_password(PASSWORD, h)
    assert not verify_password(PASSWORD + "x", h)
    assert hash_password(PASSWORD) != h  # salted
    with pytest.raises(ValueError):
        hash_password("too short")
    assert not verify_password(PASSWORD, "garbage")


def test_first_account_must_be_admin(env):
    _, _, db = env
    with db() as s, pytest.raises(ValueError, match="first account must be an admin"):
        create_user(s, "vera", PASSWORD, Role.VIEWER)
    with db() as s, pytest.raises(ValueError, match="Usernames"):
        create_user(s, "Bad Name!", PASSWORD, Role.ADMIN)


# ---- protections in front of every route ----------------------------------------


def test_unknown_host_is_refused(env):
    app, _, _ = env
    r = TestClient(app).get(f"{V1}/repositories")  # Host: testserver
    assert r.status_code == 400 and r.json()["error"]["code"] == "host_not_allowed"
    assert api_client(app).get(f"{V1}/repositories").status_code == 200


def test_state_changing_requests_need_the_request_header(env):
    app, ws, _ = env
    bare = TestClient(app, base_url="http://127.0.0.1")
    r = bare.post(f"{V1}/repositories", json={"name": "a", "path": str(ws / "classical-tls")})
    assert r.status_code == 403 and r.json()["error"]["code"] == "missing_request_header"
    assert bare.get(f"{V1}/repositories").status_code == 200  # reads do not need it
    r = bare.post(f"{V1}/auth/login", json={"username": "x", "password": "y"})
    assert r.status_code == 403


def test_security_headers_and_size_limit(env):
    app, _, _ = env
    c = api_client(app)
    r = c.get(f"{V1}/repositories")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    r = c.post(f"{V1}/scans", content=b"x" * (2 * 1024 * 1024 + 1), headers={"Content-Type": "application/json"})
    assert r.status_code == 413

    def chunks():
        yield b'{"repository_id": "x"}'

    r = c.post(f"{V1}/scans", content=chunks(), headers={"Content-Type": "application/json"})
    assert r.status_code == 411 and r.json()["error"]["code"] == "length_required"


def test_bearer_token_mode(env, tmp_path):
    app, ws, _ = env
    settings = Settings(database_url=app.state.settings.database_url, workspaces=(ws.resolve(),), api_token="t0ken-xyz")
    tapp = create_app(settings)
    c = TestClient(tapp, base_url="http://127.0.0.1")
    assert c.get(f"{V1}/repositories").status_code == 401
    assert c.get(f"{V1}/repositories", headers={"Authorization": "Bearer wrong"}).status_code == 401
    ok = {"Authorization": "Bearer t0ken-xyz"}
    # automation clients send the token, not a cookie, so the browser request header is not needed
    r = c.post(f"{V1}/repositories", json={"name": "a", "path": str(ws / "classical-tls")}, headers=ok)
    assert r.status_code == 201
    assert c.get(f"{V1}/auth/me", headers=ok).json()["mode"] == "token"


# ---- local mode and accounts ------------------------------------------------------


def test_local_mode_ends_when_the_first_account_exists(env):
    app, _, db = env
    c = api_client(app)
    me = c.get(f"{V1}/auth/me").json()
    assert me["authenticated"] and me["mode"] == "local" and me["role"] == "admin"
    users(db, ("root", "admin"))
    assert c.get(f"{V1}/auth/me").json() == {"authenticated": False, "mode": "accounts"}
    assert c.get(f"{V1}/repositories").status_code == 401
    assert c.get(f"{V1}/health").status_code == 200  # health stays public


def test_login_logout_and_cookie(env):
    app, _, db = env
    users(db, ("root", "admin"))
    c = api_client(app)
    r = c.post(f"{V1}/auth/login", json={"username": "root", "password": "wrong password!"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_credentials"
    r = c.post(f"{V1}/auth/login", json={"username": "ROOT", "password": PASSWORD})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    token = c.cookies.get(COOKIE)
    with db() as s:  # only a hash of the session token is stored
        ids = s.scalars(select(UserSession.id)).all()
        assert token not in ids and len(ids) == 1
        assert s.scalar(select(AuditEvent).where(AuditEvent.action == "auth.login")) is not None
    assert c.get(f"{V1}/auth/me").json()["name"] == "root"
    assert c.get(f"{V1}/repositories").status_code == 200
    assert c.post(f"{V1}/auth/logout").status_code == 200
    # the old token no longer works even if a client kept it
    again = api_client(app, cookies={COOKIE: token})
    assert again.get(f"{V1}/repositories").status_code == 401


def test_login_is_throttled(env):
    app, _, db = env
    users(db, ("root", "admin"))
    c = api_client(app)
    for _ in range(5):
        assert c.post(f"{V1}/auth/login", json={"username": "root", "password": "nope nope nope"}).status_code == 401
    r = c.post(f"{V1}/auth/login", json={"username": "root", "password": PASSWORD})
    assert r.status_code == 429  # even the right password waits out the window


def test_expired_and_disabled_sessions_stop_working(env):
    app, _, db = env
    users(db, ("root", "admin"), ("vera", "viewer"))
    c = signed_in(app, "vera")
    with db() as s:
        for row in s.scalars(select(UserSession)).all():
            row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        s.commit()
    assert c.get(f"{V1}/repositories").status_code == 401
    c = signed_in(app, "vera")
    admin = signed_in(app, "root")
    vera_id = next(u["id"] for u in admin.get(f"{V1}/users").json() if u["username"] == "vera")
    assert admin.post(f"{V1}/users/{vera_id}/disable", json={"disabled": True}).status_code == 200
    assert c.get(f"{V1}/repositories").status_code == 401
    r = api_client(app).post(f"{V1}/auth/login", json={"username": "vera", "password": PASSWORD})
    assert r.status_code == 401


# ---- per-repository roles ---------------------------------------------------------


def test_viewer_sees_only_granted_repositories(env):
    app, _, db = env
    a, b, sa, sb = setup_two_repos(app, db)
    vera = signed_in(app, "vera")
    assert [r["id"] for r in vera.get(f"{V1}/repositories").json()] == [a]
    assert vera.get(f"{V1}/repositories/{a}").status_code == 200
    # another repository looks exactly like one that does not exist
    for path in [f"/repositories/{b}", f"/scans/{sb}", f"/scans/{sb}/findings", f"/scans/{sb}/report",
                 f"/scans/{sb}/cbom", f"/scans/{sb}/graph", f"/scans/{sb}/result"]:  # fmt: skip
        r = vera.get(V1 + path)
        assert r.status_code == 404, path
    assert vera.get(f"{V1}/scans/{sa}/report").status_code == 200
    assert {s["repository_id"] for s in vera.get(f"{V1}/scans").json()} == {a}
    findings = vera.get(f"{V1}/findings").json()["items"]
    assert findings and {f["repository_row_id"] for f in findings} == {a}
    dash = vera.get(f"{V1}/dashboard").json()
    assert dash["repositories"] == 1 and dash["scans"] == 1
    assert vera.get(f"{V1}/settings").json()["approved_workspaces"] == []  # paths are for admins


def test_viewer_cannot_change_anything(env):
    app, ws, db = env
    a, _, sa, _ = setup_two_repos(app, db)
    for who in ["vera", "ivy"]:  # ivy has an operator grant but is a viewer, so she stays a viewer
        c = signed_in(app, who)
        r = c.post(f"{V1}/scans", json={"repository_id": a})
        assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden", who
        r = c.post(f"{V1}/migrations/preview", json={"repository_id": a, "recipe_id": "go-tls-pq-readiness"})
        assert r.status_code == 403
        finding = c.get(f"{V1}/scans/{sa}/findings").json()["items"][0]["finding_id"]
        assert c.post(f"{V1}/ai/explain", json={"scan_id": sa, "finding_id": finding}).status_code == 403
        r = c.post(f"{V1}/repositories", json={"name": "x", "path": str(ws / "symmetric-only")})
        assert r.status_code == 403
        assert c.get(f"{V1}/users").status_code == 403


def test_operator_works_on_granted_repository_only(env):
    app, _, db = env
    a, b, _, _ = setup_two_repos(app, db)
    otto = signed_in(app, "otto")
    assert otto.post(f"{V1}/scans", json={"repository_id": a}).status_code == 201
    assert otto.post(f"{V1}/scans", json={"repository_id": b}).status_code == 404
    r = otto.post(f"{V1}/migrations/preview", json={"repository_id": a, "recipe_id": "go-tls-pq-readiness"})
    assert r.status_code == 201
    mig = r.json()
    assert otto.get(f"{V1}/migrations/{mig['id']}").status_code == 200
    assert signed_in(app, "vera").get(f"{V1}/migrations/{mig['id']}").status_code == 200  # viewer can read
    with db() as s:
        events = s.scalars(select(AuditEvent).where(AuditEvent.action == "migration.previewed")).all()
        assert [e.actor for e in events] == ["otto"]
    # operators cannot register repositories or manage accounts
    assert otto.get(f"{V1}/users").status_code == 403


def test_admin_manages_accounts_and_grants(env):
    app, _, db = env
    a, b, _, _ = setup_two_repos(app, db)
    root = signed_in(app, "root")
    assert len(root.get(f"{V1}/repositories").json()) == 2
    r = root.post(f"{V1}/users", json={"username": "nina", "password": PASSWORD, "role": "operator"})
    assert r.status_code == 201 and r.json()["grants"] == {}
    nina_id = r.json()["id"]
    assert (
        root.post(f"{V1}/users", json={"username": "nina", "password": PASSWORD, "role": "viewer"}).status_code == 422
    )
    assert root.post(f"{V1}/users", json={"username": "x1", "password": "short", "role": "viewer"}).status_code == 422
    nina = signed_in(app, "nina")
    assert nina.get(f"{V1}/repositories").json() == []
    r = root.put(f"{V1}/users/{nina_id}/grants/{b}", json={"role": "operator"})
    assert r.status_code == 200 and r.json()["grants"] == {b: "operator"}
    assert root.put(f"{V1}/users/{nina_id}/grants/{b}", json={"role": "admin"}).status_code == 422
    assert [x["id"] for x in nina.get(f"{V1}/repositories").json()] == [b]  # takes effect without signing in again
    assert root.put(f"{V1}/users/{nina_id}/grants/{b}", json={"role": None}).status_code == 200
    assert nina.get(f"{V1}/repositories").json() == []
    root_id = next(u["id"] for u in root.get(f"{V1}/users").json() if u["username"] == "root")
    r = root.post(f"{V1}/users/{root_id}/disable", json={"disabled": True})
    assert r.status_code == 409
    with db() as s:
        actions = {e.action for e in s.scalars(select(AuditEvent)).all()}
    assert {"user.created", "user.grant"} <= actions
    _ = a


def test_cross_site_preflight_is_refused(env):
    app, _, _ = env
    r = api_client(app).options(
        f"{V1}/scans",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
                 "Access-Control-Request-Headers": CSRF_HEADER},
    )  # fmt: skip
    assert "access-control-allow-origin" not in r.headers
