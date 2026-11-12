"""GitHub App integration against an in-memory GitHub (tests/fake_github.py). No real GitHub is contacted."""

import hashlib
import hmac
import json
import shutil
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from kyberlift.api.app import create_app
from kyberlift.api.config import Settings
from kyberlift.api.db import upgrade
from kyberlift.github_integration import (
    GitHubClient,
    GitHubError,
    GitHubNotConfigured,
    GitHubSettings,
    PullRequestRefused,
    app_jwt,
    open_pull_request,
    pr_body,
    split_repository,
    verify_signature,
)
from kyberlift.migration_planner import build_plan
from kyberlift.patch_engine import generate_patch, tree_digest, write_artifacts
from kyberlift.patch_engine.engine import Patch
from kyberlift.scanner import scan_path
from kyberlift.verifier import VerificationStatus, verify_patch
from kyberlift.verifier.engine import Verification

from ..conftest import EXAMPLES, api_client
from ..fake_github import INSTALLATION_TOKEN, FakeGitHub

V1 = "/api/v1"
REPO = "octo-test/pq-demo"
SECRET = "webhook-secret-for-tests"
FORBIDDEN = ("/merge", "/protection", "/branches/")


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path = tmp_path_factory.mktemp("key") / "app.pem"
    path.write_bytes(pem)
    path.chmod(0o600)
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return path, pem, public


@pytest.fixture(scope="module")
def verified(tmp_path_factory):
    """A real patch and a real PASSED verification of the classical-tls fixture."""
    tmp = tmp_path_factory.mktemp("verified")
    repo = tmp / "classical-tls"
    shutil.copytree(EXAMPLES / "classical-tls", repo)
    patch = generate_patch(repo, "go-tls-pq-readiness", approved_plan_id=build_plan(scan_path(repo)).plan_id)
    write_artifacts(patch, tmp / "patch")
    v = verify_patch(repo, tmp / "patch")
    assert v.status is VerificationStatus.PASSED, v.summary
    return repo, patch, v


def fixture_files() -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in (EXAMPLES / "classical-tls").iterdir() if p.is_file()}


def make(keys, *, installed=True, files=None):
    path, _pem, public = keys
    fake = FakeGitHub(public_key=public, issuer="Iv23liTestClientId")
    fake.add_repo(REPO, fixture_files() if files is None else files, installed=installed)
    settings = GitHubSettings(
        issuer="Iv23liTestClientId", private_key_file=path, webhook_secret=SECRET, api_url="https://api.github.test"
    )
    return fake, GitHubClient(settings, transport=fake.transport())


def assert_never_destructive(fake: FakeGitHub) -> None:
    for method, path, _ in fake.calls:
        assert method in {"GET", "POST"}, (method, path)
        assert not any(f in path for f in FORBIDDEN), path


# ---- units -------------------------------------------------------------------


def test_app_jwt_claims(keys):
    _path, pem, public = keys
    now = time.time()
    claims = jwt.decode(app_jwt("Iv23liX", pem, now), public, algorithms=["RS256"])
    assert claims["iss"] == "Iv23liX" and claims["iat"] == int(now) - 60 and claims["exp"] - int(now) <= 600
    assert jwt.get_unverified_header(app_jwt("1", pem))["alg"] == "RS256"


def test_webhook_signature():
    body = b'{"zen":"Keep it logically awesome."}'
    good = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    assert verify_signature(SECRET, body, good)
    flipped = good[:-1] + ("1" if good[-1] == "0" else "0")
    for bad in [None, "", good.replace("sha256=", "sha1="), flipped, "sha256=" + "0" * 64]:
        assert not verify_signature(SECRET, body, bad)
    assert not verify_signature(SECRET, body + b" ", good) and not verify_signature("", body, good)


def test_repository_names_and_key_file_checks(tmp_path, keys):
    assert split_repository("octo-test/pq-demo") == ("octo-test", "pq-demo")
    for bad in ["octo", "a/b/c", "../x", "o/..", "o /x", "-o/x"]:
        with pytest.raises(ValueError):
            split_repository(bad)
    with pytest.raises(GitHubNotConfigured, match="not configured"):
        GitHubSettings().read_private_key()
    loose = tmp_path / "loose.pem"
    loose.write_bytes(keys[1])
    loose.chmod(0o644)
    with pytest.raises(GitHubNotConfigured, match="chmod 600"):
        GitHubSettings(issuer="1", private_key_file=loose).read_private_key()
    status = GitHubSettings(issuer="1", private_key_file=keys[0], webhook_secret="very-distinct-secret-value").status()
    assert (
        status["configured"] and status["webhook_secret_set"] and "very-distinct-secret-value" not in json.dumps(status)
    )


def test_pr_body_covers_every_required_section(verified):
    _repo, patch, v = verified
    body = pr_body(patch, v)
    for section in ["## Purpose", "## Affected cryptographic usage", "## Exact changes", "```diff", "## Relevant standards",
                    "## Verification", "## Known limitations", "## Rollback", "## Before merging", "does not merge it"]:  # fmt: skip
        assert section in body, section
    assert "tls.X25519MLKEM768" in body and "Status: **PASSED**" in body and "local test peer" in body
    assert "server.go:12" in body and "fips/203" in body


# ---- pull request flow ------------------------------------------------------


def test_opens_a_pull_request_with_exactly_the_verified_files(keys, verified):
    repo, patch, v = verified
    fake, client = make(keys)
    before = tree_digest(repo)
    result = open_pull_request(
        client, patch=patch, verification=v, local_root=repo, github_repository=REPO, approve=True
    )
    assert (
        result.number == 1
        and result.url.endswith("/pull/1")
        and result.branch.startswith("kyberlift/go-tls-pq-readiness-klx-")
    )
    assert result.files == ["client.go", "kyberlift_pq_readiness_test.go", "server.go"]
    pr = fake.pulls[0]
    assert (
        pr["base"] == "main"
        and pr["head"] == result.branch
        and pr["draft"] is False
        and pr["title"].startswith("Kyberlift:")
    )
    after = fake.files_at(REPO, result.branch)
    for f in patch.files:
        assert hashlib.sha256(after[f.path]).hexdigest() == f.sha256_after
    assert after["kyberlift_pq_readiness_test.go"].startswith(b"// Code generated by Kyberlift")
    assert after["go.mod"] == fixture_files()["go.mod"]  # untouched files stay as they were
    assert fake.files_at(REPO, "main") == fixture_files()  # the default branch is never written
    assert fake.token_requests[0] == {
        "repositories": ["pq-demo"],
        "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read"},
    }
    assert_never_destructive(fake)
    assert tree_digest(repo) == before  # the local repository is never modified


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda p, v: (p, v, False), "explicit approval"),
        (
            lambda p, v: (p, v.model_copy(update={"status": VerificationStatus.FAILED}), True),
            "Only a PASSED verification",
        ),
        (lambda p, v: (p, v.model_copy(update={"patch_sha256": "0" * 64}), True), "different patch"),
        (lambda p, v: (p.model_copy(update={"preview": True}), v, True), "approved, prepared patch"),
    ],
)
def test_refuses_before_contacting_github(keys, verified, mutate, message):
    repo, patch, v = verified
    fake, client = make(keys)
    p, ver, approve = mutate(patch, v)
    with pytest.raises(PullRequestRefused, match=message):
        open_pull_request(client, patch=p, verification=ver, local_root=repo, github_repository=REPO, approve=approve)
    assert fake.calls == []


def test_refuses_when_github_holds_different_code(keys, verified):
    repo, patch, v = verified
    files = fixture_files()
    files["server.go"] += b"\n// changed on GitHub after verification\n"
    fake, client = make(keys, files=files)
    with pytest.raises(PullRequestRefused, match="differs from the verified original"):
        open_pull_request(client, patch=patch, verification=v, local_root=repo, github_repository=REPO, approve=True)
    assert not any(m == "POST" and "/git/" in p for m, p, _ in fake.calls) and fake.pulls == []


def test_refuses_existing_branch_and_uninstalled_repository(keys, verified):
    repo, patch, v = verified
    fake, client = make(keys)
    open_pull_request(client, patch=patch, verification=v, local_root=repo, github_repository=REPO, approve=True)
    with pytest.raises(PullRequestRefused, match="already exists"):
        open_pull_request(client, patch=patch, verification=v, local_root=repo, github_repository=REPO, approve=True)
    assert len(fake.pulls) == 1
    fake2, client2 = make(keys, installed=False)
    with pytest.raises(GitHubError, match="not installed"):
        open_pull_request(client2, patch=patch, verification=v, local_root=repo, github_repository=REPO, approve=True)
    assert fake2.pulls == [] and not any(m == "POST" and "/repos/" in p for m, p, _ in fake2.calls)


def test_refuses_when_the_local_copy_changed(keys, verified, tmp_path):
    repo, patch, v = verified
    local = tmp_path / "local"
    shutil.copytree(repo, local)
    (local / "client.go").write_text((local / "client.go").read_text() + "\n// local edit\n")
    fake, client = make(keys)
    with pytest.raises(PullRequestRefused, match="local repository differs"):
        open_pull_request(client, patch=patch, verification=v, local_root=local, github_repository=REPO, approve=True)
    assert fake.calls == []


def test_errors_never_contain_the_token(keys):
    fake, client = make(keys)
    with pytest.raises(GitHubError) as exc:
        client.request("GET", f"/repos/{REPO}/nope", INSTALLATION_TOKEN)
    assert INSTALLATION_TOKEN not in str(exc.value)


# ---- API -----------------------------------------------------------------------


@pytest.fixture
def api(tmp_path, keys):
    ws = tmp_path / "ws"
    shutil.copytree(EXAMPLES / "classical-tls", ws / "classical-tls")
    url = f"sqlite:///{tmp_path / 'g.db'}"
    upgrade(url)
    fake, _ = make(keys)
    settings = Settings(
        database_url=url,
        workspaces=(ws.resolve(),),
        github=GitHubSettings(
            issuer="Iv23liTestClientId",
            private_key_file=keys[0],
            webhook_secret=SECRET,
            api_url="https://api.github.test",
        ),
    )
    client = api_client(create_app(settings, github_transport=fake.transport()))
    return client, fake, ws


def verified_migration(client, ws):
    rid = client.post(f"{V1}/repositories", json={"name": "demo", "path": str(ws / "classical-tls")}).json()["id"]
    m = client.post(f"{V1}/migrations/preview", json={"repository_id": rid, "recipe_id": "go-tls-pq-readiness"}).json()
    v = client.post(f"{V1}/migrations/{m['id']}/verify", json={"approve_plan_id": m["plan_id"]}).json()
    assert v["status"] == "PASSED"
    return m, v


def signed(body: dict) -> tuple[bytes, dict]:
    raw = json.dumps(body).encode()
    return raw, {"X-Hub-Signature-256": "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()}


def test_api_pull_request_and_webhook_lifecycle(api):
    client, fake, ws = api
    st = client.get(f"{V1}/github/status").json()
    assert st["configured"] and st["webhook_secret_set"] and SECRET not in json.dumps(st)
    assert client.get(f"{V1}/github/repositories").json() == [REPO]
    m, v = verified_migration(client, ws)
    path = f"{V1}/migrations/{m['id']}/pull-request"
    assert (
        client.post(path, json={"verification_id": v["id"], "github_repository": REPO, "approve": False}).status_code
        == 422
    )
    assert (
        client.post(
            path, json={"verification_id": v["id"], "github_repository": "not a repo", "approve": True}
        ).status_code
        == 422
    )
    r = client.post(path, json={"verification_id": v["id"], "github_repository": REPO, "approve": True})
    assert r.status_code == 201, r.text
    pr = r.json()
    assert pr["number"] == 1 and pr["state"] == "OPEN"
    assert client.get(f"{V1}/migrations/{m['id']}").json()["state"] == "PULL_REQUEST_OPENED"
    assert client.get(f"{V1}/verifications/{v['id']}").json()["pull_request"]["url"] == pr["url"]
    again = client.post(path, json={"verification_id": v["id"], "github_repository": REPO, "approve": True})
    assert again.status_code == 409 and again.json()["error"]["code"] == "pull_request_exists"
    assert_never_destructive(fake)

    hook = f"{V1}/github/webhook"
    base = {"repository": {"full_name": REPO}, "pull_request": {"number": 1}, "sender": {"login": "reviewer"}}
    raw, headers = signed({**base, "action": "closed", "pull_request": {"number": 1, "merged": True}})
    assert (
        client.post(
            hook,
            content=raw,
            headers={**headers, "X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=" + "0" * 64},
        ).status_code
        == 401
    )
    assert client.post(hook, content=raw, headers={"X-GitHub-Event": "pull_request"}).status_code == 401
    raw_r, h_r = signed({**base, "action": "submitted", "review": {"state": "approved"}})
    assert (
        client.post(hook, content=raw_r, headers={**h_r, "X-GitHub-Event": "pull_request_review"}).json()[
            "migration_state"
        ]
        == "APPROVED"
    )
    done = client.post(hook, content=raw, headers={**headers, "X-GitHub-Event": "pull_request"}).json()
    assert done == {"result": "recorded", "pull_request_state": "MERGED", "migration_state": "MERGED"}
    other, h_o = signed({**base, "action": "closed", "pull_request": {"number": 99, "merged": True}})
    assert (
        client.post(hook, content=other, headers={**h_o, "X-GitHub-Event": "pull_request"}).json()["result"]
        == "ignored"
    )
    ping, h_p = signed({"zen": "x"})
    assert client.post(hook, content=ping, headers={**h_p, "X-GitHub-Event": "ping"}).json() == {"result": "pong"}


def test_api_closed_without_merge_blocks_the_migration(api):
    client, _fake, ws = api
    m, v = verified_migration(client, ws)
    client.post(
        f"{V1}/migrations/{m['id']}/pull-request",
        json={"verification_id": v["id"], "github_repository": REPO, "approve": True},
    )
    raw, h = signed(
        {
            "action": "closed",
            "repository": {"full_name": REPO},
            "pull_request": {"number": 1, "merged": False},
            "sender": {"login": "x"},
        }
    )
    assert (
        client.post(f"{V1}/github/webhook", content=raw, headers={**h, "X-GitHub-Event": "pull_request"}).json()[
            "migration_state"
        ]
        == "BLOCKED"
    )


def test_api_without_github_configuration(tmp_path):
    url = f"sqlite:///{tmp_path / 'n.db'}"
    upgrade(url)
    client = api_client(create_app(Settings(database_url=url)))
    assert client.get(f"{V1}/github/status").json()["configured"] is False
    assert client.get(f"{V1}/github/repositories").json()["error"]["code"] == "github_not_configured"
    r = client.post(f"{V1}/github/webhook", content=b"{}", headers={"X-GitHub-Event": "ping"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "webhook_not_configured"


def test_unverified_migration_cannot_become_a_pull_request(api):
    client, fake, ws = api
    rid = client.post(f"{V1}/repositories", json={"name": "demo", "path": str(ws / "classical-tls")}).json()["id"]
    m = client.post(f"{V1}/migrations/preview", json={"repository_id": rid, "recipe_id": "go-tls-pq-readiness"}).json()
    r = client.post(
        f"{V1}/migrations/{m['id']}/pull-request",
        json={"verification_id": "nope", "github_repository": REPO, "approve": True},
    )
    assert r.status_code == 404 and fake.pulls == []


def test_patch_and_verification_round_trip_through_json(verified):
    _repo, patch, v = verified
    assert Patch.model_validate_json(patch.model_dump_json()) == patch
    assert Verification.model_validate_json(v.model_dump_json()).status is VerificationStatus.PASSED
    assert isinstance(Path, type)


def test_cli_github_commands(verified, tmp_path, monkeypatch):
    from kyberlift.cli.main import app
    from typer.testing import CliRunner

    repo, patch, v = verified
    patch_dir = tmp_path / "p"
    write_artifacts(patch, patch_dir)
    evidence = tmp_path / "evidence.json"
    evidence.write_text(v.model_dump_json())
    runner = CliRunner()
    monkeypatch.delenv("KYBERLIFT_GITHUB_APP_ID", raising=False)
    assert "configured             False" in runner.invoke(app, ["github", "status"]).output
    args = [
        "github",
        "pr",
        str(repo),
        "--patch-dir",
        str(patch_dir),
        "--evidence",
        str(evidence),
        "--github-repo",
        REPO,
    ]
    preview = runner.invoke(app, args)
    assert preview.exit_code == 2 and "## Purpose" in preview.output and "Nothing was sent to GitHub" in preview.output
    unconfigured = runner.invoke(app, [*args, "--approve"])
    assert unconfigured.exit_code == 2 and "not configured" in unconfigured.output


def test_explains_which_setup_step_is_missing(keys, verified):
    """GitHub answers 404 for all three; the owner saw the vague message in a live setup."""
    repo, patch, v = verified

    def attempt(fake, client):
        with pytest.raises(GitHubError) as exc:
            open_pull_request(
                client, patch=patch, verification=v, local_root=repo, github_repository=REPO, approve=True
            )
        assert fake.pulls == []
        return str(exc.value)

    fake, client = make(keys, installed=False)
    fake.app_permissions = {"metadata": "read"}  # app created without repository permissions
    msg = attempt(fake, client)
    assert "no contents or pull requests permission" in msg and "Read and write" in msg

    fake, client = make(keys, installed=False)
    assert "not installed on the octo-test account" in attempt(fake, client)

    fake, client = make(keys, installed=False)
    fake.installation_accounts = ["octo-test"]  # installed, repository not selected
    assert "pq-demo is not selected" in attempt(fake, client)


def test_status_reports_an_unusable_key_file(tmp_path):
    from kyberlift.github_integration.config import GitHubSettings

    missing = GitHubSettings(issuer="Iv23liX", private_key_file=tmp_path / "nope.pem")
    status = missing.status()
    assert status["private_key_file_set"] is True and "cannot be read" in status["private_key_problem"]
    assert status["configured"] is False
    key = tmp_path / "k.pem"
    key.write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\nx\n")  # never printed by status
    key.chmod(0o644)
    status = GitHubSettings(issuer="Iv23liX", private_key_file=key).status()
    assert "readable by other users" in status["private_key_problem"] and status["configured"] is False
    assert "PRIVATE KEY" not in str(status)
