from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = REPO_ROOT / "examples" / "go"


@pytest.fixture(scope="session")
def examples() -> Path:
    return EXAMPLES


def api_client(app, **kwargs):
    """A test client that calls the API the way the dashboard does: on loopback, with the request header
    that state-changing calls need. Tests of those protections build their own TestClient."""
    from fastapi.testclient import TestClient
    from kyberlift.api.auth import CSRF_HEADER

    headers = {CSRF_HEADER: "1", **kwargs.pop("headers", {})}
    return TestClient(app, base_url=kwargs.pop("base_url", "http://127.0.0.1"), headers=headers, **kwargs)


def drain_jobs(client) -> None:
    """Run every queued job the way the background worker would, but on this thread, so tests
    never depend on thread timing."""
    while client.app.state.worker.run_once():
        pass


def run_job(client, response, expect: str = "SUCCEEDED") -> dict:
    """Take a 202 job response, run the worker, and return the finished job."""
    assert response.status_code == 202, response.text
    drain_jobs(client)
    job = client.get(f"/api/v1/jobs/{response.json()['id']}").json()
    assert job["status"] == expect, job
    return job


def start_scan(client, repository_id: str) -> dict:
    """Queue a scan, run it, and return the stored scan."""
    job = run_job(client, client.post("/api/v1/scans", json={"repository_id": repository_id}))
    return client.get(f"/api/v1/scans/{job['result_id']}").json()


def preview(client, repository_id: str, recipe_id: str, **extra) -> dict:
    """Queue a migration preview, run it, and return the stored migration."""
    body = {"repository_id": repository_id, "recipe_id": recipe_id, **extra}
    job = run_job(client, client.post("/api/v1/migrations/preview", json=body))
    return client.get(f"/api/v1/migrations/{job['result_id']}").json()


def verify(client, migration_id: str, plan_id: str, expect: str = "SUCCEEDED") -> dict:
    """Queue a verification, run it, and return the finished job."""
    body = {"approve_plan_id": plan_id}
    return run_job(client, client.post(f"/api/v1/migrations/{migration_id}/verify", json=body), expect)
