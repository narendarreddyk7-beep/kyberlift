"""The API on PostgreSQL. Skipped unless KYBERLIFT_TEST_POSTGRES_URL names an empty, disposable
database, for example:

    KYBERLIFT_TEST_POSTGRES_URL=postgresql+psycopg://postgres:secret@127.0.0.1:5432/kyberlift_test

The test drops every Kyberlift table in that database when it finishes.
"""

import os
import shutil
import threading

import pytest
from alembic import command
from kyberlift.api.app import create_app
from kyberlift.api.auth import Role, create_user, find_user, grant
from kyberlift.api.config import Settings
from kyberlift.api.db import alembic_config, make_engine, make_session_factory, upgrade
from kyberlift.api.jobs import JobContext, JobKind, JobStatus, Worker, enqueue
from kyberlift.api.models import Job, ScanRun
from sqlalchemy import func, inspect, select

from ..conftest import EXAMPLES, api_client, preview, start_scan, verify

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
            "repository_access", "jobs"} <= tables  # fmt: skip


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
    scan = start_scan(bob, rid)
    assert scan["findings_total"] == 2
    sid = scan["id"]
    assert len(bob.get(f"{V1}/scans/{sid}/findings").json()["items"]) == 2
    assert bob.get(f"{V1}/scans/{sid}/cbom").status_code == 200
    m = preview(bob, rid, "go-tls-pq-readiness")
    done = verify(bob, m["id"], m["plan_id"])
    assert bob.get(f"{V1}/verifications/{done['result_id']}").json()["status"] == "PASSED"
    dash = bob.get(f"{V1}/dashboard").json()
    assert dash["repositories"] == 1 and dash["scans"] == 1
    assert bob.post(f"{V1}/auth/logout").status_code == 200


def test_a_job_is_claimed_by_exactly_one_worker_on_postgres(pg):
    """The claim is a conditional UPDATE; under READ COMMITTED the loser must see zero rows, not a second run."""
    url, ws = pg
    settings = Settings(database_url=url, workspaces=(ws.resolve(),), run_worker=False)
    app = create_app(settings)
    client = api_client(app)
    rid = client.post(f"{V1}/repositories", json={"name": "classical-tls", "path": str(ws / "classical-tls")}).json()[
        "id"
    ]
    sessions = make_session_factory(make_engine(url))
    with sessions() as db:
        for _ in range(8):
            enqueue(db, JobKind.SCAN, rid, "test", {})
        db.commit()

    ctx = JobContext(settings=settings)
    barrier = threading.Barrier(4)

    def drain(worker):
        barrier.wait(30)
        while worker.run_once():
            pass

    threads = [threading.Thread(target=drain, args=(Worker(sessions, ctx, name=f"w{i}"),)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(180)

    with sessions() as db:
        jobs = db.scalars(select(Job)).all()
        assert len(jobs) == 8
        assert all(j.status == JobStatus.SUCCEEDED.value for j in jobs), [j.error for j in jobs]
        assert len({j.result_id for j in jobs}) == 8
        assert db.scalar(select(func.count()).select_from(ScanRun)) == 8
