"""HTTP API: real scans, plans, previews and verification through the documented endpoints."""

import shutil
from pathlib import Path

import pytest
from kyberlift.api.app import create_app
from kyberlift.api.config import Settings
from kyberlift.api.db import alembic_config, make_session_factory, upgrade
from kyberlift.api.models import AuditEvent, Base
from kyberlift.cbom import validation_errors
from kyberlift.patch_engine import tree_digest
from sqlalchemy import create_engine, inspect, select

from ..conftest import EXAMPLES, api_client, preview, run_job, start_scan, verify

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
    return api_client(app), workspace, app, tmp_path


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
        "evidence_artifacts", "audit_events", "pull_requests", "users", "sessions", "repository_access", "jobs",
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
    client = api_client(create_app(Settings(database_url=f"sqlite:///{tmp_path / 'empty.db'}")))
    assert client.get(f"{V1}/health").json()["status"] == "degraded"


def test_scan_findings_and_cbom_through_the_api(env):
    client, workspace, *_ = env
    repo = register(client, workspace / "classical-tls")
    assert (
        client.post(f"{V1}/repositories", json={"name": "again", "path": str(workspace / "classical-tls")}).status_code
        == 409
    )
    queued = client.post(f"{V1}/scans", json={"repository_id": repo})
    assert queued.status_code == 202 and queued.json()["status"] == "QUEUED"
    job = run_job(client, queued)
    assert job["kind"] == "scan" and job["result_kind"] == "scan" and job["finished_at"]
    sid = job["result_id"]
    scanned = client.get(f"{V1}/scans/{sid}").json()
    assert scanned["status"] == "COMPLETED" and scanned["findings_total"] == 2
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
    m = preview(client, repo, "go-tls-pq-readiness")
    assert m["status"] == "PREPARED" and m["preview"] is True and m["state"] == "READY_FOR_REVIEW"
    assert "tls.X25519MLKEM768" in m["patch"]["diff"] and len(m["plan"]["items"]) == 2 and m["verification_ids"] == []
    mid = m["id"]

    # State transitions: verification needs the approval of the plan that was previewed.
    assert client.post(f"{V1}/migrations/{mid}/verify", json={}).status_code == 422
    wrong = client.post(f"{V1}/migrations/{mid}/verify", json={"approve_plan_id": "KLP-0000000000000000"})
    assert wrong.status_code == 409 and wrong.json()["error"]["code"] == "plan_not_approved"

    done = verify(client, mid, m["plan_id"])
    v = client.get(f"{V1}/verifications/{done['result_id']}").json()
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
        "migration.preview_queued",
        "migration.previewed",
        "verification.queued",
        "migration.plan_approved",
        "verification.completed",
    ]


def test_preview_with_nothing_to_change_cannot_be_verified(env):
    client, workspace, *_ = env
    repo = register(client, workspace / "classical-rsa-signature")
    m = preview(client, repo, "go-tls-pq-readiness")
    assert m["status"] == "NO_CHANGES" and len(m["plan"]["expert_review"]) == 3
    r = client.post(f"{V1}/migrations/{m['id']}/verify", json={"approve_plan_id": m["plan_id"]})
    assert r.status_code == 409 and r.json()["error"]["code"] == "nothing_to_verify"


def test_source_changed_after_preview_is_refused(env):
    client, workspace, *_ = env
    repo = register(client, workspace / "classical-tls")
    m = preview(client, repo, "go-tls-pq-readiness")
    server = workspace / "classical-tls" / "server.go"
    server.write_text(server.read_text().replace("\t\t\ttls.X25519,\n", ""))
    # The source is only rebuilt by the worker, so this is reported on the job, not the request.
    job = verify(client, m["id"], m["plan_id"], expect="FAILED")
    assert job["error_code"] in {"plan_not_approved", "source_changed"}, job
    assert client.get(f"{V1}/migrations/{m['id']}").json()["verification_ids"] == []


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
    client = api_client(create_app(Settings(database_url=url)))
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
    client = api_client(create_app(Settings(database_url=url, workspaces=(tmp_path,), api_token="s3cret-test-token")))
    assert client.get(f"{V1}/health").status_code == 200  # health needs no token and reveals no data
    for headers in [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic s3cret-test-token"}]:
        for method, path in [("get", "repositories"), ("post", "scans"), ("get", "recipes"), ("get", "evidence/x")]:
            r = getattr(client, method)(f"{V1}/{path}", headers=headers)
            assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized", (headers, path)
    ok = client.get(f"{V1}/repositories", headers={"Authorization": "Bearer s3cret-test-token"})
    assert ok.status_code == 200


def test_dashboard_numbers_come_from_stored_rows(env):
    client, workspace, *_ = env
    empty = client.get(f"{V1}/dashboard").json()
    assert empty["repositories"] == 0 and empty["findings_total"] == 0 and empty["recent_scans"] == []
    tls = register(client, workspace / "classical-tls", "tls")
    rsa = register(client, workspace / "classical-rsa-signature", "rsa")
    start_scan(client, tls)
    sid = start_scan(client, tls)["id"]  # a second scan must not double count
    start_scan(client, rsa)
    d = client.get(f"{V1}/dashboard").json()
    assert (d["repositories"], d["scans"], d["findings_total"]) == (2, 3, 5)
    assert d["findings_by_risk"] == {"HIGH": 2, "MEDIUM": 2, "UNKNOWN": 1} and d["findings_requiring_review"] == 5
    assert d["active_migration_plans"] == 0 and d["successful_verifications"] == 0 and d["blocked_migrations"] == 0
    assert d["recent_scans"][0]["repository_name"] == "rsa" and len(d["recent_scans"]) == 3
    m = preview(client, tls, "go-tls-pq-readiness")
    assert client.get(f"{V1}/dashboard").json()["active_migration_plans"] == 1
    verify(client, m["id"], m["plan_id"])
    d = client.get(f"{V1}/dashboard").json()
    assert d["active_migration_plans"] == 0 and d["successful_verifications"] == 1
    listing = client.get(f"{V1}/migrations").json()
    assert listing[0]["latest_verification"]["status"] == "PASSED" and listing[0]["changes"] == 2
    assert client.get(f"{V1}/verifications").json()[0]["status"] == "PASSED"
    found = client.get(f"{V1}/findings").json()
    assert found["total"] == 5 and {f["repository_name"] for f in found["items"]} == {"tls", "rsa"}
    assert client.get(f"{V1}/findings", params={"repository_id": tls}).json()["total"] == 2
    assert all(
        f["scan_run_id"] == sid for f in client.get(f"{V1}/findings", params={"repository_id": tls}).json()["items"]
    )


def test_finding_detail_report_graph_plan_and_settings(env):
    client, workspace, *_ = env
    repo = register(client, workspace / "classical-tls")
    sid = start_scan(client, repo)["id"]
    fid = next(
        f["finding_id"]
        for f in client.get(f"{V1}/scans/{sid}/findings").json()["items"]
        if f["file_path"] == "server.go"
    )
    d = client.get(f"{V1}/scans/{sid}/findings/{fid}").json()
    assert d["excerpt"]["available"] and d["excerpt"]["start_line"] == 8
    assert any("CurvePreferences: []tls.CurveID{" in ln for ln in d["excerpt"]["lines"])
    assert (
        d["assessment"]["automation"]["recipe_id"] == "go-tls-pq-readiness"
        and d["plan_items"][0]["state"] == "READY_FOR_REVIEW"
    )
    assert client.get(f"{V1}/scans/{sid}/findings/KLF-nope").status_code == 404
    # The file changes after the scan: no stale or misleading excerpt is shown.
    server = workspace / "classical-tls" / "server.go"
    server.write_text("// moved\n" + server.read_text())
    stale = client.get(f"{V1}/scans/{sid}/findings/{fid}").json()["excerpt"]
    assert stale["available"] is False and "changed since this scan" in stale["reason"]

    base = client.get(f"{V1}/scans/{sid}/report").json()
    crit = client.get(
        f"{V1}/scans/{sid}/report", params={"data_sensitivity": "long_lived_secret", "exposure": "internet"}
    ).json()
    assert base["by_risk"] == {"HIGH": 2} and crit["by_risk"] == {"CRITICAL": 2} and base["context_provided"] is False
    md = client.get(f"{V1}/scans/{sid}/report.md")
    assert md.headers["content-type"].startswith("text/plain") and md.text.startswith("# Kyberlift migration report")
    assert client.get(f"{V1}/scans/{sid}/report", params={"exposure": "moon"}).status_code == 422
    g = client.get(f"{V1}/scans/{sid}/graph").json()
    assert {n["type"] for n in g["nodes"]} == {"repository", "source_file", "operation", "algorithm", "library"}
    assert len(client.get(f"{V1}/scans/{sid}/plan").json()["items"]) == 2
    assert client.get(f"{V1}/scans/{sid}/result").json()["scan_id"]
    s = client.get(f"{V1}/settings").json()
    assert s["approved_workspaces"] == [str(workspace.resolve())] and s["github_integration"]["configured"] is False
    assert s["ai_assistant"]["configured"] is False and "api_token" not in json_text(s)


def json_text(obj) -> str:
    import json

    return json.dumps(obj)


def test_built_dashboard_is_served_without_shadowing_the_api(tmp_path, monkeypatch):
    import kyberlift.api.app as app_module

    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>Kyberlift</title>")
    (dist / "assets" / "app.js").write_text("console.log(1)")
    (tmp_path / "secret.txt").write_text("outside dist")
    monkeypatch.setattr(app_module, "web_dist", lambda: dist.resolve())
    url = f"sqlite:///{tmp_path / 'w.db'}"
    upgrade(url)
    client = api_client(create_app(Settings(database_url=url)))
    home = client.get("/")
    assert home.status_code == 200 and "Kyberlift" in home.text
    assert "frame-ancestors 'none'" in home.headers["content-security-policy"]
    assert client.get("/findings").text == home.text  # client-side routes fall back to index.html
    assert client.get("/assets/app.js").text == "console.log(1)"
    assert (
        client.get("/%2e%2e/secret.txt").text == home.text and "outside dist" not in client.get("/..%2fsecret.txt").text
    )
    assert client.get(f"{V1}/health").json()["status"] == "ok"
    missing = client.get("/api/v1/nope")
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "not_found"


def test_committed_openapi_document_is_current():
    import subprocess
    import sys

    from ..conftest import REPO_ROOT

    r = subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "export_openapi.py"), "--check"],
                       capture_output=True, text=True, check=False)  # fmt: skip
    assert r.returncode == 0, r.stderr


def test_repository_names_are_unique_and_not_blank(env):
    client, ws = env[0], env[1]
    register(client, ws / "classical-tls", name="Payments")
    other = client.post(f"{V1}/repositories", json={"name": "payments", "path": str(ws / "classical-rsa-signature")})
    assert other.status_code == 409 and other.json()["error"]["code"] == "name_taken"
    blank = client.post(f"{V1}/repositories", json={"name": "   ", "path": str(ws / "classical-rsa-signature")})
    assert blank.status_code == 422
    trimmed = client.post(
        f"{V1}/repositories", json={"name": "  ledger  ", "path": str(ws / "classical-rsa-signature")}
    )
    assert trimmed.status_code == 201 and trimmed.json()["name"] == "ledger"


def test_the_usage_graph_names_the_repository(env):
    client, ws = env[0], env[1]
    rid = register(client, ws / "classical-tls", name="edge-gateway")
    scan = start_scan(client, rid)
    graph = client.get(f"{V1}/scans/{scan['id']}/graph").json()
    repo = next(n for n in graph["nodes"] if n["type"] == "repository")
    assert repo["label"] == "edge-gateway"
