"""`kyberlift users ...` and the network-binding guard of `kyberlift serve`."""

import shutil

from kyberlift.api.auth import authenticate, find_user
from kyberlift.api.db import make_engine, make_session_factory
from kyberlift.api.models import AuditEvent, Repository
from kyberlift.cli.main import app
from sqlalchemy import select
from typer.testing import CliRunner

from ..conftest import EXAMPLES

runner = CliRunner()
PASSWORD = "correct horse battery"


def env_for(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    monkeypatch.setenv("KYBERLIFT_DATABASE_URL", url)
    monkeypatch.delenv("KYBERLIFT_API_TOKEN", raising=False)
    return make_session_factory(make_engine(url))


def add(username, role, password=PASSWORD):
    return runner.invoke(app, ["users", "add", username, "--role", role, "--password-stdin"], input=password + "\n")


def test_users_lifecycle(tmp_path, monkeypatch):
    db = env_for(tmp_path, monkeypatch)
    r = runner.invoke(app, ["users", "list"])
    assert r.exit_code == 0 and "local single-user mode" in r.output
    r = add("vera", "viewer")
    assert r.exit_code == 2 and "first account must be an admin" in r.output
    assert add("root", "admin").exit_code == 0
    assert add("vera", "viewer").exit_code == 0
    r = add("weak", "viewer", password="short")
    assert r.exit_code == 2 and "12" in r.output
    assert add("root", "admin").exit_code == 2  # duplicate
    assert add("x", "superuser").exit_code == 2

    shutil.copytree(EXAMPLES / "classical-tls", tmp_path / "repo")
    with db() as s:
        s.add(Repository(id="r1", name="demo", path=str(tmp_path / "repo"), scanner_repository_id="x"))
        s.commit()
    r = runner.invoke(app, ["users", "grant", "vera", "--repository", "demo", "--role", "operator"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["users", "grant", "vera", "--repository", "nope", "--role", "viewer"])
    assert r.exit_code == 2 and "No repository" in r.output
    assert "Registered repositories in this database: demo." in r.output
    r = runner.invoke(app, ["users", "grant", "vera", "--repository", "r1", "--role", "admin"])
    assert r.exit_code == 2
    r = runner.invoke(app, ["users", "list"])
    assert "root  admin" in r.output and "vera  viewer  grants: demo=operator" in r.output

    assert runner.invoke(app, ["users", "disable", "vera"]).exit_code == 0
    with db() as s:
        assert authenticate(s, "vera", PASSWORD) is None
    assert "DISABLED" in runner.invoke(app, ["users", "list"]).output
    assert runner.invoke(app, ["users", "enable", "vera"]).exit_code == 0
    r = runner.invoke(app, ["users", "passwd", "vera", "--password-stdin"], input="another long password\n")
    assert r.exit_code == 0
    with db() as s:
        assert authenticate(s, "vera", "another long password") is not None
        assert authenticate(s, "vera", PASSWORD) is None
        assert find_user(s, "nobody") is None
        actions = [e.action for e in s.scalars(select(AuditEvent)).all()]
    assert {"user.created", "user.grant", "user.disabled", "user.enabled", "user.password_changed"} <= set(actions)
    assert runner.invoke(app, ["users", "disable", "nobody"]).exit_code == 2


def test_serve_refuses_network_binding_in_local_mode(tmp_path, monkeypatch):
    env_for(tmp_path, monkeypatch)
    r = runner.invoke(app, ["serve", "--host", "0.0.0.0"])  # noqa: S104 - checks that this is refused
    assert r.exit_code == 2 and "local single-user mode" in r.output
