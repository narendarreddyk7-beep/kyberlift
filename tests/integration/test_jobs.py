"""The background job queue: claiming, failure handling, recovery and isolation between users."""

import shutil
import threading

import pytest
from kyberlift.api.app import create_app
from kyberlift.api.auth import Role, create_user, find_user, grant
from kyberlift.api.config import Settings
from kyberlift.api.db import make_engine, make_session_factory, upgrade
from kyberlift.api.jobs import JobContext, JobKind, JobStatus, Worker, enqueue, recover_interrupted
from kyberlift.api.models import Job, Repository
from sqlalchemy import select

from ..conftest import EXAMPLES, api_client, drain_jobs, run_job, start_scan

V1 = "/api/v1"
PASSWORD = "correct horse battery"


@pytest.fixture
def env(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    for name in ["classical-tls", "symmetric-only"]:
        shutil.copytree(EXAMPLES / name, ws / name)
    url = f"sqlite:///{tmp_path / 'jobs.db'}"
    upgrade(url)
    settings = Settings(database_url=url, workspaces=(ws.resolve(),), run_worker=False)
    app = create_app(settings)
    return api_client(app), ws, app, make_session_factory(make_engine(url))


def register(client, path, name="demo"):
    r = client.post(f"{V1}/repositories", json={"name": name, "path": str(path)})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_a_queued_scan_reports_its_progress_and_result(env):
    client, ws, _, _ = env
    repo = register(client, ws / "classical-tls")
    queued = client.post(f"{V1}/scans", json={"repository_id": repo})
    assert queued.status_code == 202
    job = queued.json()
    assert job["status"] == "QUEUED" and job["result_id"] is None and job["step"] == "waiting for a worker"
    # The request returned before any work happened: no scan exists yet.
    assert client.get(f"{V1}/scans").json() == []

    finished = run_job(client, queued)
    assert finished["result_kind"] == "scan" and finished["started_at"] and finished["finished_at"]
    assert finished["step"] is None and finished["error"] is None
    scan = client.get(f"{V1}/scans/{finished['result_id']}").json()
    assert scan["status"] == "COMPLETED" and scan["findings_total"] == 2


def test_a_failing_job_is_recorded_not_raised(env):
    client, ws, app, sessions = env
    repo = register(client, ws / "classical-tls")
    queued = client.post(f"{V1}/scans", json={"repository_id": repo})
    shutil.rmtree(ws / "classical-tls")  # the directory disappears before the worker runs
    job = run_job(client, queued, expect="FAILED")
    assert job["error_code"] == "invalid_path" and "does not exist" in job["error"]
    assert job["finished_at"] and job["result_id"] is None
    assert app.state.worker.run_once() is False  # the queue is empty, not stuck on the bad job


def test_an_unknown_recipe_or_finding_is_refused_before_anything_is_queued(env):
    client, ws, _, sessions = env
    repo = register(client, ws / "classical-tls")
    r = client.post(f"{V1}/migrations/preview", json={"repository_id": repo, "recipe_id": "nope"})
    assert r.status_code == 422
    r = client.post(
        f"{V1}/migrations/preview",
        json={"repository_id": repo, "recipe_id": "go-tls-pq-readiness", "finding_ids": ["KLF-nothere"]},
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_selection"
    with sessions() as db:
        assert db.scalars(select(Job)).all() == []


def test_jobs_are_listed_per_repository_and_hidden_from_other_users(env):
    client, ws, app, sessions = env
    a = register(client, ws / "classical-tls", "a")
    b = register(client, ws / "symmetric-only", "b")
    start_scan(client, a)
    start_scan(client, b)
    assert len(client.get(f"{V1}/jobs").json()) == 2
    assert [j["repository_id"] for j in client.get(f"{V1}/jobs", params={"repository_id": a}).json()] == [a]
    assert client.get(f"{V1}/jobs", params={"active": True}).json() == []
    other = next(j["id"] for j in client.get(f"{V1}/jobs").json() if j["repository_id"] == b)

    with sessions() as db:
        create_user(db, "root", PASSWORD, Role.ADMIN)
        create_user(db, "vera", PASSWORD, Role.VIEWER)
        grant(db, find_user(db, "vera"), a, Role.VIEWER)
        db.commit()
    vera = api_client(app)
    assert vera.post(f"{V1}/auth/login", json={"username": "vera", "password": PASSWORD}).status_code == 200
    visible = vera.get(f"{V1}/jobs").json()
    assert [j["repository_id"] for j in visible] == [a]
    assert vera.get(f"{V1}/jobs/{other}").status_code == 404  # indistinguishable from a missing job


def test_a_job_is_claimed_by_exactly_one_worker(env):
    """Two workers racing for the same queue must not run a job twice."""
    client, ws, app, sessions = env
    repo = register(client, ws / "classical-tls")
    with sessions() as db:
        for _ in range(6):
            enqueue(db, JobKind.SCAN, repo, "test", {})
        db.commit()

    ctx = JobContext(settings=app.state.settings)
    workers = [Worker(sessions, ctx, name=f"w{i}") for i in range(3)]
    ran: list[bool] = []
    lock = threading.Lock()

    def drain(w):
        while True:
            took = w.run_once()
            with lock:
                ran.append(took)
            if not took:
                return

    threads = [threading.Thread(target=drain, args=(w,)) for w in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)

    with sessions() as db:
        jobs = db.scalars(select(Job)).all()
        assert len(jobs) == 6
        assert all(j.status == JobStatus.SUCCEEDED.value for j in jobs), [j.error for j in jobs]
        assert len({j.result_id for j in jobs}) == 6  # six distinct scans, so nothing ran twice
        assert all(j.worker in {"w0", "w1", "w2"} for j in jobs)


def test_jobs_left_running_by_a_dead_process_are_failed_at_startup(env):
    client, ws, _, sessions = env
    repo = register(client, ws / "classical-tls")
    with sessions() as db:
        job = enqueue(db, JobKind.SCAN, repo, "test", {})
        job.status = JobStatus.RUNNING.value
        job.worker = "worker-that-died"
        db.commit()
        job_id = job.id

    assert recover_interrupted(sessions, "some-other-worker") == 0  # a live worker elsewhere keeps its jobs
    assert recover_interrupted(sessions, "worker-that-died") == 1
    body = client.get(f"{V1}/jobs/{job_id}").json()
    assert body["status"] == "FAILED" and body["error_code"] == "interrupted"
    assert "stopped before this job finished" in body["error"]
    assert recover_interrupted(sessions, "worker-that-died") == 0  # nothing left to recover


def test_the_worker_thread_runs_jobs_on_its_own(env):
    """The run_once() the other tests use is the same path the thread takes."""
    client, ws, app, _ = env
    repo = register(client, ws / "classical-tls")
    worker = Worker(make_session_factory(make_engine(app.state.settings.database_url)),
                    JobContext(settings=app.state.settings), name="live", poll_seconds=0.02)  # fmt: skip
    queued = client.post(f"{V1}/scans", json={"repository_id": repo}).json()
    worker.start()
    try:
        deadline = threading.Event()
        for _ in range(600):  # up to 60s
            if client.get(f"{V1}/jobs/{queued['id']}").json()["status"] in {"SUCCEEDED", "FAILED"}:
                break
            deadline.wait(0.1)
    finally:
        worker.stop()
    body = client.get(f"{V1}/jobs/{queued['id']}").json()
    assert body["status"] == "SUCCEEDED" and body["worker"] == "live"
    assert client.get(f"{V1}/scans/{body['result_id']}").json()["findings_total"] == 2


def test_verification_runs_as_a_job_and_the_evidence_is_stored(env):
    client, ws, _, _ = env
    repo = register(client, ws / "classical-tls")
    m = client.post(f"{V1}/migrations/preview", json={"repository_id": repo, "recipe_id": "go-tls-pq-readiness"})
    migration = client.get(f"{V1}/migrations/{run_job(client, m)['result_id']}").json()
    v = client.post(f"{V1}/migrations/{migration['id']}/verify", json={"approve_plan_id": migration["plan_id"]})
    job = run_job(client, v)
    assert job["kind"] == "verify" and job["result_kind"] == "verification"
    result = client.get(f"{V1}/verifications/{job['result_id']}").json()
    assert result["status"] == "PASSED"
    assert {"patch.diff", "rollback.diff"} <= {e["name"] for e in result["evidence"]}


def test_repository_deleted_between_queueing_and_running(env):
    client, ws, _, sessions = env
    repo = register(client, ws / "classical-tls")
    client.post(f"{V1}/scans", json={"repository_id": repo})
    with sessions() as db:
        db.delete(db.get(Repository, repo))
        db.commit()
    drain_jobs(client)
    with sessions() as db:
        assert db.scalars(select(Job)).all() == []  # the job went with the repository


def test_a_worker_limited_to_some_kinds_leaves_the_rest_queued(env):
    """The sandbox worker takes only verify jobs, so the API process never needs Docker."""
    client, ws, app, sessions = env
    repo = register(client, ws / "classical-tls")
    with sessions() as db:
        scan = enqueue(db, JobKind.SCAN, repo, "test", {}).id
        db.commit()
    ctx = JobContext(settings=app.state.settings)
    assert Worker(sessions, ctx, name="sandbox", kinds=("verify",)).run_once() is False
    assert client.get(f"{V1}/jobs/{scan}").json()["status"] == "QUEUED"
    assert Worker(sessions, ctx, name="api", kinds=("scan", "preview")).run_once() is True
    body = client.get(f"{V1}/jobs/{scan}").json()
    assert body["status"] == "SUCCEEDED" and body["worker"] == "api"


def test_unknown_job_kinds_in_the_settings_are_refused():
    from kyberlift.api.config import parse_kinds

    assert parse_kinds("") == () and parse_kinds(" Scan, preview ") == ("scan", "preview")
    with pytest.raises(ValueError, match="Unknown job kind"):
        parse_kinds("verify,deploy")
