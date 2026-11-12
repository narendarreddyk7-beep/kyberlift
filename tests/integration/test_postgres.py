"""The API on PostgreSQL. Skipped unless KYBERLIFT_TEST_POSTGRES_URL names an empty, disposable
database, for example:

    KYBERLIFT_TEST_POSTGRES_URL=postgresql+psycopg://postgres:secret@127.0.0.1:5432/kyberlift_test

The test drops every Kyberlift table in that database when it finishes.
"""

import os
import shutil

import pytest
from alembic import command
from kyberlift.api.app import create_app
from kyberlift.api.auth import Role, create_user, find_user, grant
from kyberlift.api.config import Settings
from kyberlift.api.db import alembic_config, make_engine, make_session_factory, upgrade
from sqlalchemy import inspect

from ..conftest import EXAMPLES, api_client

URL = os.environ.get("KYBERLIFT_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="set KYBERLIFT_TEST_POSTGRES_URL to run against PostgreSQL")
V1 = "/api/v1"
PASSWORD = "correct horse battery"


@pytest.fixture
def pg(tmp_path):
    command.downgrade(alembic_config(URL), "base")
    upgrade(URL)
    ws = tmp_path / "ws"
    ws.mkdir()
    shutil.copytree(EXAMPLES / "classical-tls", ws / "classical-tls")
    yield URL, ws
    make_engine(URL).dispose()
    command.downgrade(alembic_config(URL), "base")


def test_migrations_create_every_table(pg):
    url, _ = pg
    tables = set(inspect(make_engine(url)).get_table_names())
    assert {"repositories", "scan_runs", "crypto_findings", "migration_plans", "patch_runs", "verification_runs",
            "evidence_artifacts", "audit_events", "pull_requests", "users", "sessions",
            "repository_access"} <= tables  # fmt: skip


def test_full_flow_with_accounts(pg):
    url, ws = pg
    app = create_app(Settings(database_url=url, workspaces=(ws.resolve(),)))
    local = api_client(app)
    repo = local.post(f"{V1}/repositories", json={"name": "classical-tls", "path": str(ws / "classical-tls")})
    assert repo.status_code == 201, repo.text
    rid = repo.json()["id"]
    db = make_session_factory(make_engine(url))
    with db() as s:
        create_user(s, "alice", PASSWORD, Role.ADMIN)
        create_user(s, "bob", PASSWORD, Role.OPERATOR)
        grant(s, find_user(s, "bob"), rid, Role.OPERATOR)
        s.commit()
    assert local.get(f"{V1}/repositories").status_code == 401  # local mode ended
    bob = api_client(app)
    assert bob.post(f"{V1}/auth/login", json={"username": "bob", "password": PASSWORD}).status_code == 200
    scan = bob.post(f"{V1}/scans", json={"repository_id": rid})
    assert scan.status_code == 201 and scan.json()["findings_total"] == 2
    sid = scan.json()["id"]
    assert len(bob.get(f"{V1}/scans/{sid}/findings").json()["items"]) == 2
    assert bob.get(f"{V1}/scans/{sid}/cbom").status_code == 200
    m = bob.post(f"{V1}/migrations/preview", json={"repository_id": rid, "recipe_id": "go-tls-pq-readiness"})
    assert m.status_code == 201, m.text
    v = bob.post(f"{V1}/migrations/{m.json()['id']}/verify", json={"approve_plan_id": m.json()["plan_id"]})
    assert v.status_code == 201 and v.json()["status"] == "PASSED", v.text
    dash = bob.get(f"{V1}/dashboard").json()
    assert dash["repositories"] == 1 and dash["scans"] == 1
    assert bob.post(f"{V1}/auth/logout").status_code == 200
