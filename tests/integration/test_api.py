"""HTTP API: real scans, plans, previews and verification through the documented endpoints."""

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from kyberlift.api.app import create_app
from kyberlift.api.config import Settings
from kyberlift.api.db import alembic_config, make_session_factory, upgrade
from kyberlift.api.models import AuditEvent, Base
from kyberlift.cbom import validation_errors
from kyberlift.patch_engine import tree_digest
from sqlalchemy import create_engine, inspect, select

from ..conftest import EXAMPLES

V1 = "/api/v1"


@pytest.fixture
def env(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for name in ["classical-tls", "classical-rsa-signature", "symmetric-only"]:
        shutil.copytree(EXAMPLES / name, workspace / name)
    url = f"sqlite:///{tmp_path / 'api.db'}"
    upgrade(url)  # the real Alembic migrations, not create_all
    settings = Settings(database_url=url, workspaces=(workspace.resolve(),))
    app = create_app(settings)
    return TestClient(app), workspace, app, tmp_path


def register(client, path: Path, name="demo") -> str:
    r = client.post(f"{V1}/repositories", json={"name": name, "path": str(path)})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_migrations_create_exactly_the_model_schema(tmp_path):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    url = f"sqlite:///{tmp_path / 'm.db'}"
    upgrade(url)
    engine = create_engine(url)
    assert set(inspect(engine).get_table_names()) - {"alembic_version"} == {
        "repositories", "scan_runs", "crypto_findings", "migration_plans", "patch_runs", "verification_runs",
        "evidence_artifacts", "audit_events",
    }  # fmt: skip
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
    assert alembic_config(url).get_main_option("script_location").endswith("infrastructure/migrations")


def test_health_and_openapi(env):
    client = env[0]
    h = client.get(f"{V1}/health").json()
    assert h["status"] == "ok" and h["database"] == "ok" and h["approved_workspaces"] == 1
    paths = client.get("/api/openapi.json").json()["paths"]
    for p in ["/api/v1/repositories", "/api/v1/scans", "/api/v1/scans/{scan_id}/findings", "/api/v1/scans/{scan_id}/cbom",
              "/api/v1/migrations/preview", "/api/v1/migrations/{migration_id}/verify",
              "/api/v1/verifications/{verification_id}", "/api/v1/evidence/{evidence_id}"]:  # fmt: skip
        assert p in paths, p
    assert "X-Request-ID" in client.get(f"{V1}/health").headers


def test_health_reports_an_unmigrated_database(tmp_path):
    client = TestClient(create_app(Settings(database_url=f"sqlite:///{tmp_path / 'empty.db'}")))
    assert client.get(f"{V1}/health").json()["status"] == "degraded"


def test_scan_findings_and_cbom_through_the_api(env):
    client, workspace, *_ = env
    repo = register(client, workspace / "classical-tls")
    assert (
        client.post(f"{V1}/repositories", json={"name": "again", "path": str(workspace / "classical-tls")}).status_code
        == 409
    )
    scan = client.post(f"{V1}/scans", json={"repository_id": repo})
    assert scan.status_code == 201 and scan.json()["status"] == "COMPLETED" and scan.json()["findings_total"] == 2
    sid = scan.json()["id"]
    assert client.get(f"{V1}/scans/{sid}").json()["stats"]["files_scanned"] == 2
    found = client.get(f"{V1}/scans/{sid}/findings").json()
    assert found["total"] == 2 and {f["file_path"] for f in found["items"]} == {"client.go", "server.go"}
    assert "tls.CurveP256" in found["items"][0]["source_evidence"]["snippet"]  # real source evidence
    assert client.get(f"{V1}/scans/{sid}/findings", params={"risk_level": "LOW"}).json()["total"] == 0
    assert client.get(f"{V1}/scans/{sid}/findings", params={"risk_level": "HIGH", "limit": 1}).json()["total"] == 2
    assert client.get(f"{V1}/scans/{sid}/findings", params={"risk_level": "SCARY"}).status_code == 422
    bom = client.get(f"{V1}/scans/{sid}/cbom").json()
    assert bom["specVersion"] == "1.7" and validation_errors(bom) == [] and len(bom["components"]) == 4
    listed = client.get(f"{V1}/repositories").json()
    assert listed[0]["scan_count"] == 1 and listed[0]["last_scan_id"] == sid
    assert client.get(f"{V1}/repositories/{repo}").json()["name"] == "demo"
    assert [s["id"] for s in client.get(f"{V1}/scans", params={"repository_id": repo}).json()] == [sid]


def test_preview_then_verify_with_explicit_approval(env):
    client, workspace, app, _ = env
    repo_dir = workspace / "classical-tls"
    before = tree_digest(repo_dir)
    repo = register(client, repo_dir)
    preview = client.post(f"{V1}/migrations/preview", json={"repository_id": repo, "recipe_id": "go-tls-pq-readiness"})
    assert preview.status_code == 201, preview.text
    m = preview.json()
    assert m["status"] == "PREPARED" and m["preview"] is True and m["state"] == "READY_FOR_REVIEW"
    assert "tls.X25519MLKEM768" in m["patch"]["diff"] and len(m["plan"]["items"]) == 2 and m["verification_ids"] == []
    mid = m["id"]

    # State transitions: verification needs the approval of the plan that was previewed.
    assert client.post(f"{V1}/migrations/{mid}/verify", json={}).status_code == 422
    wrong = client.post(f"{V1}/migrations/{mid}/verify", json={"approve_plan_id": "KLP-0000000000000000"})
    assert wrong.status_code == 409 and wrong.json()["error"]["code"] == "plan_not_approved"

    ok = client.post(f"{V1}/migrations/{mid}/verify", json={"approve_plan_id": m["plan_id"]})
    assert ok.status_code == 201, ok.text
    v = ok.json()
    assert v["status"] == "PASSED" and v["state"] == "VERIFIED"
    assert any(s["name"] == "interoperability" and s["status"] == "PASSED" for s in v["verification"]["steps"])
    assert client.get(f"{V1}/verifications/{v['id']}").json()["status"] == "PASSED"
    report = next(e for e in v["evidence"] if e["kind"] == "evidence-report")
    evidence = client.get(f"{V1}/evidence/{report['id']}").json()
    assert evidence["sha256"] == report["sha256"] and '"status": "PASSED"' in evidence["content"]
    assert {"patch.diff", "rollback.diff", "tests.diff"} <= {e["name"] for e in v["evidence"]}
    after = client.get(f"{V1}/migrations/{mid}").json()
    assert after["state"] == "VERIFIED" and after["preview"] is False and after["verification_ids"] == [v["id"]]
    assert tree_digest(repo_dir) == before  # the API never modified the repository

    with make_session_factory(create_engine(app.state.settings.database_url))() as db:
        actions = [a.action for a in db.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()]
    assert actions == [
        "repository.registered",
        "migration.previewed",
        "migration.plan_approved",
        "verification.completed",
    ]


def test_preview_with_nothing_to_change_cannot_be_verified(env):
    client, workspace, *_ = env
    repo = register(client, workspace / "classical-rsa-signature")
    m = client.post(f"{V1}/migrations/preview", json={"repository_id": repo, "recipe_id": "go-tls-pq-readiness"}).json()
    assert m["status"] == "NO_CHANGES" and len(m["plan"]["expert_review"]) == 3
    r = client.post(f"{V1}/migrations/{m['id']}/verify", json={"approve_plan_id": m["plan_id"]})
    assert r.status_code == 409 and r.json()["error"]["code"] == "nothing_to_verify"


def test_source_changed_after_preview_is_refused(env):
    client, workspace, *_ = env
    repo = register(client, workspace / "classical-tls")
    m = client.post(f"{V1}/migrations/preview", json={"repository_id": repo, "recipe_id": "go-tls-pq-readiness"}).json()
    server = workspace / "classical-tls" / "server.go"
    server.write_text(server.read_text().replace("\t\t\ttls.X25519,\n", ""))
    r = client.post(f"{V1}/migrations/{m['id']}/verify", json={"approve_plan_id": m["plan_id"]})
    assert r.status_code == 409 and r.json()["error"]["code"] in {"plan_not_approved", "source_changed"}


def test_filesystem_access_is_limited_to_approved_workspaces(env):
    client, workspace, _, tmp_path = env
    outside = tmp_path / "outside"
    shutil.copytree(EXAMPLES / "classical-tls", outside)
    (workspace / "link").symlink_to(outside, target_is_directory=True)
    (workspace / "file.txt").write_text("x")
    cases = {
        str(outside): (403, "outside_workspace"),
        str(workspace / ".." / "outside"): (403, "outside_workspace"),  # path traversal
        str(workspace / "link"): (403, "outside_workspace"),  # symlink escape
        "/etc": (403, "outside_workspace"),
        "relative/path": (422, "invalid_path"),
        str(workspace / "missing"): (422, "invalid_path"),
        str(workspace / "file.txt"): (422, "invalid_path"),
    }
    for path, (status, code) in cases.items():
        r = client.post(f"{V1}/repositories", json={"name": "x", "path": path})
        assert (r.status_code, r.json()["error"]["code"]) == (status, code), path
    assert client.get(f"{V1}/repositories").json() == []
    # A registered directory later replaced by a link to somewhere else is refused at scan time.
    repo = register(client, workspace / "symmetric-only")
    shutil.rmtree(workspace / "symmetric-only")
    (workspace / "symmetric-only").symlink_to(outside, target_is_directory=True)
    r = client.post(f"{V1}/scans", json={"repository_id": repo})
    assert r.status_code == 403 and r.json()["error"]["code"] == "outside_workspace"


def test_no_workspace_configured_means_nothing_can_be_registered(tmp_path):
    url = f"sqlite:///{tmp_path / 'x.db'}"
    upgrade(url)
    client = TestClient(create_app(Settings(database_url=url)))
    r = client.post(f"{V1}/repositories", json={"name": "x", "path": str(tmp_path)})
    assert r.status_code == 403 and r.json()["error"]["code"] == "no_workspaces"


def test_invalid_input_and_missing_resources(env):
    client, workspace, *_ = env
    for body in [
        {},
        {"name": "", "path": "/x"},
        {"name": "ok", "path": "/x", "extra": 1},
        {"name": "<script>", "path": "/x"},
    ]:
        assert client.post(f"{V1}/repositories", json=body).status_code == 422
    assert client.post(f"{V1}/scans", json={"repository_id": "nope"}).status_code == 404
    assert client.post(f"{V1}/scans", json={"path": "/etc"}).status_code == 422  # scans take an id, never a path
    for url in ["scans/nope", "scans/nope/findings", "scans/nope/cbom", "repositories/nope", "migrations/nope",
                "verifications/nope", "evidence/nope"]:  # fmt: skip
        r = client.get(f"{V1}/{url}")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found", url
    repo = register(client, workspace / "classical-tls")
    r = client.post(f"{V1}/migrations/preview", json={"repository_id": repo, "recipe_id": "nope"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unknown_recipe"
    r = client.post(
        f"{V1}/migrations/preview",
        json={"repository_id": repo, "recipe_id": "go-tls-pq-readiness", "finding_ids": ["KLF-x"]},
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_selection"
    injection = client.get(f"{V1}/scans", params={"repository_id": "x' OR '1'='1"})
    assert injection.status_code == 200 and injection.json() == []
    assert {r["recipe_id"] for r in client.get(f"{V1}/recipes").json()} == {
        "go-tls-pq-readiness",
        "go-toolchain-pq-readiness",
    }


def test_bearer_token_is_enforced_on_the_server(tmp_path):
    url = f"sqlite:///{tmp_path / 't.db'}"
    upgrade(url)
    client = TestClient(create_app(Settings(database_url=url, workspaces=(tmp_path,), api_token="s3cret-test-token")))
    assert client.get(f"{V1}/health").status_code == 200  # health needs no token and reveals no data
    for headers in [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic s3cret-test-token"}]:
        for method, path in [("get", "repositories"), ("post", "scans"), ("get", "recipes"), ("get", "evidence/x")]:
            r = getattr(client, method)(f"{V1}/{path}", headers=headers)
            assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized", (headers, path)
    ok = client.get(f"{V1}/repositories", headers={"Authorization": "Bearer s3cret-test-token"})
    assert ok.status_code == 200
