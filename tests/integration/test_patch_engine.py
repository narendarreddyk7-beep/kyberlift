"""Patch engine: real diffs, isolation, approval, scope limits, idempotency, generated tests that really run."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from kyberlift.cli.main import app
from kyberlift.migration_planner import build_plan
from kyberlift.patch_engine import PatchNotApproved, PatchStatus, PatchUsageError, generate_patch, tree_digest
from kyberlift.patch_engine.diffing import unified_diff
from kyberlift.patch_engine.engine import PatchError, boundary_violations, raise_go_line
from kyberlift.patch_engine.gitinfo import head_commit
from kyberlift.patch_engine.workspace import Workspace, WorkspaceError, is_secret_like
from kyberlift.scanner import scan_path
from kyberlift.schema import MigrationStatus
from typer.testing import CliRunner

from ..conftest import EXAMPLES

runner = CliRunner()
TLS, MOD = "go-tls-pq-readiness", "go-toolchain-pq-readiness"
GO_ENV = {**os.environ, "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local", "GOPROXY": "off"}


def copy_fixture(tmp_path: Path, name: str) -> Path:
    repo = tmp_path / name
    shutil.copytree(EXAMPLES / name, repo)
    return repo


def plan_id(repo: Path) -> str:
    return build_plan(scan_path(repo)).plan_id


def git_apply(repo: Path, diff: str) -> None:
    if not diff:
        return
    f = repo.parent / f"apply-{abs(hash(diff))}.diff"
    f.write_text(diff)
    subprocess.run(["git", "apply", str(f)], cwd=repo, check=True, capture_output=True)


def go_test(repo: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["go", "test", "-count=1", "-v", "./..."], cwd=repo, capture_output=True, text=True, env=GO_ENV
    )


def added_lines(diff: str) -> list[str]:
    return [ln for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")]


def removed_lines(diff: str) -> list[str]:
    return [ln for ln in diff.splitlines() if ln.startswith("-") and not ln.startswith("---")]


# ---- preview -------------------------------------------------------------


def test_preview_produces_a_minimal_diff_and_leaves_the_repository_untouched(tmp_path):
    repo = copy_fixture(tmp_path, "classical-tls")
    before = tree_digest(repo)
    p = generate_patch(repo, TLS, preview=True)
    assert tree_digest(repo) == before and p.original_repository_unchanged
    assert p.status is PatchStatus.PREPARED and p.preview and not p.approval.patch_generation_approved
    assert p.state is MigrationStatus.READY_FOR_REVIEW  # a preview does not advance the migration
    assert sorted(f.path for f in p.files) == ["client.go", "server.go"]
    assert added_lines(p.diff) == [
        "+\tcfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256} // want: go-tls-explicit-classical-groups",
        "+\t\t\ttls.X25519MLKEM768,",
    ]
    assert removed_lines(p.diff) == [
        "-\tcfg.CurvePreferences = []tls.CurveID{tls.CurveP256} // want: go-tls-explicit-classical-groups"
    ]
    assert {c.name: c.status.value for c in p.checks} == dict.fromkeys(
        ["preconditions", "transformation", "scope", "boundaries", "syntax-and-format", "post-condition",
         "idempotency", "diff-applies", "generated-tests"], "PASSED")  # fmt: skip
    assert "not been compiled, tested or verified" in p.notice
    assert "kyberlift_pq_readiness_test.go" not in p.diff  # tests are kept separate from the source diff


def test_nothing_ready_means_no_changes(tmp_path):
    for name in ["tls-defaults", "hybrid-pq-tls", "classical-rsa-signature", "symmetric-only", "empty-repo"]:
        p = generate_patch(EXAMPLES / name, TLS, preview=True)
        assert p.status is PatchStatus.NO_CHANGES and p.diff == "" and p.applied == [] and p.files == []
    (tmp_path / "go.mod").write_text("module example.test/m\n\ngo 1.22\n")
    (tmp_path / "c.go").write_text(
        'package p\n\nimport "crypto/tls"\n\nvar C = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n'
    )
    p = generate_patch(tmp_path, TLS, preview=True)
    assert p.status is PatchStatus.NO_CHANGES and p.diff == ""
    assert [s.state for s in p.skipped] == ["BLOCKED"] and "go-line-supports-hybrid" in p.skipped[0].reasons[0]


def test_only_ready_items_are_patched_and_others_are_explained():
    p = generate_patch(EXAMPLES / "tls-conditional-groups", TLS, preview=True)
    assert [a.finding_location for a in p.applied] == ["config.go:11"]
    assert {(s.start_line, s.state) for s in p.skipped} == {(19, "NEEDS_CONTEXT"), (25, "BLOCKED")}
    assert "+\t\tcfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}" in p.diff
    assert len(added_lines(p.diff)) == 1 and len(removed_lines(p.diff)) == 1


# ---- approval --------------------------------------------------------------


def test_writing_a_patch_requires_approval_of_the_current_plan(tmp_path):
    repo = copy_fixture(tmp_path, "classical-tls")
    with pytest.raises(PatchNotApproved, match="not approved"):
        generate_patch(repo, TLS)
    with pytest.raises(PatchNotApproved, match="different state of the source"):
        generate_patch(repo, TLS, approved_plan_id="KLP-0000000000000000")
    approved = plan_id(repo)
    p = generate_patch(repo, TLS, approved_plan_id=approved)
    assert p.status is PatchStatus.PREPARED and p.approval.patch_generation_approved
    assert p.approval.approved_plan_id == approved and not p.approval.patch_application_approved
    assert p.state is MigrationStatus.PATCH_PREPARED
    # The source changes after approval: the old approval no longer applies.
    (repo / "server.go").write_text((repo / "server.go").read_text().replace("\t\t\ttls.X25519,\n", ""))
    with pytest.raises(PatchNotApproved):
        generate_patch(repo, TLS, approved_plan_id=approved)


def test_usage_errors():
    with pytest.raises(PatchUsageError, match="Unknown recipe"):
        generate_patch(EXAMPLES / "classical-tls", "nope", preview=True)
    with pytest.raises(PatchUsageError, match="No plan item"):
        generate_patch(EXAMPLES / "classical-tls", TLS, preview=True, finding_ids=["KLF-nope"])


def test_finding_filter_limits_the_change():
    fid = next(
        i.finding_id for i in build_plan(scan_path(EXAMPLES / "classical-tls")).items if i.file_path == "server.go"
    )
    p = generate_patch(EXAMPLES / "classical-tls", TLS, preview=True, finding_ids=[fid])
    assert [f.path for f in p.files] == ["server.go"] and [a.finding_id for a in p.applied] == [fid]


# ---- applying, idempotency, rollback ---------------------------------------


def test_applied_patch_is_idempotent_and_rollback_restores_the_original(tmp_path):
    repo = copy_fixture(tmp_path, "classical-tls")
    original = tree_digest(repo)
    p = generate_patch(repo, TLS, approved_plan_id=plan_id(repo))
    git_apply(repo, p.diff)
    assert {f.path: f.sha256_after for f in p.files}.items() <= tree_digest(repo).items()
    again = generate_patch(repo, TLS, preview=True)
    assert again.status is PatchStatus.NO_CHANGES and again.diff == ""
    git_apply(repo, p.rollback_diff)
    assert tree_digest(repo) == original


def test_generated_tests_pass_on_patched_code_and_fail_without_the_patch(tmp_path):
    p = generate_patch(EXAMPLES / "classical-tls", TLS, preview=True)
    (gen,) = p.generated_tests
    assert gen.path == "kyberlift_pq_readiness_test.go" and not gen.replaces_existing
    assert {t.name: t.role for t in gen.targets} == {"ClientConfig": "client", "ServerConfig": "server"}

    unpatched = copy_fixture(tmp_path / "u", "classical-tls")
    git_apply(unpatched, p.tests_diff)
    res = go_test(unpatched)
    assert res.returncode != 0
    for role in ["ClientConfig", "ServerConfig"]:
        assert f"--- FAIL: TestKyberlift_{role}_NegotiatesHybridWithHybridOnlyPeer" in res.stdout
        assert f"--- FAIL: TestKyberlift_{role}_ListsHybridAndKeepsClassicalGroups" in res.stdout
        assert f"--- PASS: TestKyberlift_{role}_FallsBackToClassicalGroups" in res.stdout

    patched = copy_fixture(tmp_path / "p", "classical-tls")
    git_apply(patched, p.diff)
    git_apply(patched, p.tests_diff)
    res = go_test(patched)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "--- FAIL" not in res.stdout and "--- SKIP" not in res.stdout
    top_level = [ln for ln in res.stdout.splitlines() if ln.startswith("--- PASS: TestKyberlift_")]
    assert len(top_level) == 10  # 5 per configuration; fallback subtests are indented and not counted
    assert subprocess.run(["gofmt", "-l", "."], cwd=patched, capture_output=True, text=True).stdout == ""
    # The generated harness is not reported as cryptographic usage of the project.
    rescan = scan_path(patched)
    assert all(not f.file_path.startswith("kyberlift_") for f in rescan.findings)
    assert any(s.reason == "test harness generated by Kyberlift" for s in rescan.skipped_files)


def test_toolchain_recipe_patch_and_its_generated_tests(tmp_path):
    repo = copy_fixture(tmp_path, "legacy-toolchain-tls")
    p = generate_patch(repo, MOD, approved_plan_id=plan_id(repo))
    assert p.status is PatchStatus.PREPARED, [c for c in p.checks if c.status.value != "PASSED"]
    assert removed_lines(p.diff) == ["-go 1.22"] and added_lines(p.diff) == ["+go 1.24.0"]
    assert [f.path for f in p.files] == ["go.mod"] and p.applied[0].before == "go 1.22"

    unpatched = copy_fixture(tmp_path / "u", "legacy-toolchain-tls")
    git_apply(unpatched, p.tests_diff)
    res = go_test(unpatched)  # go 1.22 line: the default configuration does not offer the hybrid group
    assert res.returncode != 0 and "--- FAIL: TestKyberlift_Config_NegotiatesHybridWithHybridOnlyPeer" in res.stdout

    git_apply(repo, p.diff)
    git_apply(repo, p.tests_diff)
    res = go_test(repo)
    assert res.returncode == 0, res.stdout + res.stderr
    assert generate_patch(repo, MOD, preview=True).status is PatchStatus.NO_CHANGES


def test_two_lists_in_one_file_and_a_package_variable(tmp_path):
    (tmp_path / "go.mod").write_text("module example.test/m\n\ngo 1.24\n")
    (tmp_path / "c.go").write_text(
        'package p\n\nimport "crypto/tls"\n\n'
        "func A() *tls.Config {\n\treturn &tls.Config{\n\t\tCurvePreferences: []tls.CurveID{\n\t\t\ttls.CurveP256,\n\t\t},\n\t}\n}\n\n"
        "func B(host string) (*tls.Config, error) {\n\treturn &tls.Config{ServerName: host, CurvePreferences: []tls.CurveID{tls.X25519}}, nil\n}\n\n"
        "var Shared = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}\n"
    )
    p = generate_patch(tmp_path, TLS, preview=True)
    assert p.status is PatchStatus.PREPARED and len(p.applied) == 3 and p.diff.count("X25519MLKEM768") == 3
    assert sorted(t.name for t in p.generated_tests[0].targets) == ["A", "B", "Shared"]
    git_apply(tmp_path, p.diff)
    git_apply(tmp_path, p.tests_diff)
    res = go_test(tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "--- FAIL" not in res.stdout


def test_unsupported_shapes_get_no_generated_test(tmp_path):
    (tmp_path / "go.mod").write_text("module example.test/m\n\ngo 1.24\n")
    (tmp_path / "c.go").write_text(
        'package p\n\nimport "crypto/tls"\n\ntype opts struct{}\n\ntype srv struct{}\n\n'
        "func build(o opts) *tls.Config {\n\treturn &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n}\n\n"
        "func (s srv) cfg() *tls.Config {\n\treturn &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n}\n"
    )
    p = generate_patch(tmp_path, TLS, preview=True)
    assert len(p.applied) == 2 and p.generated_tests == [] and p.tests_diff == ""
    reasons = " | ".join(p.tests_not_generated)
    assert "o opts" in reasons and "is a method" in reasons


def test_existing_hand_written_test_file_is_not_overwritten(tmp_path):
    repo = copy_fixture(tmp_path, "classical-tls")
    (repo / "kyberlift_pq_readiness_test.go").write_text("package tlsconf\n\n// hand written\n")
    p = generate_patch(repo, TLS, preview=True)
    assert p.generated_tests == [] and any("left untouched" in r for r in p.tests_not_generated)


def test_unformatted_files_are_not_reformatted(tmp_path):
    (tmp_path / "go.mod").write_text("module example.test/m\n\ngo 1.24\n")
    src = 'package p\n\nimport "crypto/tls"\n\nvar   C = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\nvar   other   =   1\n'
    (tmp_path / "c.go").write_text(src)
    p = generate_patch(tmp_path, TLS, preview=True, include_tests=False)
    assert p.status is PatchStatus.PREPARED and len(removed_lines(p.diff)) == 1 and len(added_lines(p.diff)) == 1
    assert not any("other" in ln for ln in removed_lines(p.diff) + added_lines(p.diff))
    assert "not reformatted" in next(c.detail for c in p.checks if c.name == "syntax-and-format")


# ---- isolation and scope guards -------------------------------------------


def test_workspace_omits_secrets_symlinks_and_vcs(tmp_path):
    repo = copy_fixture(tmp_path, "classical-tls")
    (repo / ".env").write_text("TOKEN=synthetic\n")
    (repo / ".env.example").write_text("TOKEN=\n")
    (repo / "server.key").write_text("synthetic\n")
    (repo / ".git").mkdir()
    (repo / ".git" / "HEAD").write_text("0" * 40 + "\n")
    outside = tmp_path / "outside.go"
    outside.write_text("package x\n")
    (repo / "link.go").symlink_to(outside)
    with Workspace.create(repo) as ws:
        copied = set(ws.digest())
        omitted = {o.path: o.reason for o in ws.omitted}
        with pytest.raises(WorkspaceError, match="approved set"):
            ws.write("client.go", b"x", allowed={"server.go"})
        with pytest.raises(WorkspaceError):
            ws.write("../escape.go", b"x", allowed={"../escape.go"})
        with pytest.raises(WorkspaceError, match="credential"):
            ws.write(".env", b"x", allowed={".env"})
    assert {"client.go", "server.go", "go.mod", ".env.example"} <= copied
    assert {".env", "server.key", "link.go", ".git"} <= set(omitted) and not ({".env", "server.key"} & copied)
    assert not ws.path.exists()  # deleted on exit
    assert head_commit(repo) == "0" * 40


def test_secret_name_patterns():
    for name in [".env", ".env.prod", "id_rsa", "deploy.pem", "x/credentials.json", "service-account-1.json"]:
        assert is_secret_like(name), name
    for name in [".env.example", "server.go", "go.mod", "keys.go"]:
        assert not is_secret_like(name), name


def test_symlinked_source_is_never_modified(tmp_path):
    repo = copy_fixture(tmp_path, "classical-tls")
    outside = tmp_path / "outside.go"
    shutil.move(repo / "server.go", outside)
    (repo / "server.go").symlink_to(outside)
    before = outside.read_text()
    p = generate_patch(repo, TLS, preview=True)  # the scanner does not follow it, so server.go is never planned
    assert "server.go" not in {f.path for f in p.files} and outside.read_text() == before


def test_boundary_check_catches_edits_outside_the_target():
    before = "a\nb\nc\nd\n"
    assert boundary_violations(before, "a\nB\nc\nd\n", [(2, 2)]) == ([], 0)
    assert boundary_violations(before, "a\nb\nc\nD\n", [(2, 2)])[0] == [
        "line 4 changed outside the lines the recipe may edit"
    ]
    assert boundary_violations(before, "a\n  b\nc\nd\n", [(3, 3)]) == ([], 1)  # whitespace only: realigned


def test_go_line_rewrite_is_minimal_and_idempotent():
    text = "module m\r\n\r\ngo 1.21.5 // pinned\r\n\r\nrequire example.test/x v1.0.0\r\n"
    new, old, line = raise_go_line(text)
    assert (old, line) == ("1.21.5", 3) and new == text.replace("go 1.21.5 // pinned", "go 1.24.0 // pinned")
    assert raise_go_line(new) == (new, None, 3)
    assert raise_go_line("module m\n\ngo 1.26.1\n")[1] is None
    block = "module m\n\ngo 1.22\n\nrequire (\n\tgo v1\n)\n"
    assert raise_go_line(block)[0] == block.replace("go 1.22\n", "go 1.24.0\n")
    for bad in ["module m\n", "module m\ngo 1.21\ngo 1.22\n", "module m\ngo banana\n"]:
        with pytest.raises(PatchError):
            raise_go_line(bad)


def test_unified_diff_edge_cases(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    cases = {
        "no-newline.go": ("a\nb", "a\nB"),
        "dir with space/x.go": ("a\n", "b\n"),
        "formfeed.go": ("a\x0cb\nc\n", "a\x0cb\nC\n"),
        "crlf.go": ("a\r\nb\r\n", "a\r\nB\r\n"),
    }
    for rel, (old, new) in cases.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(old.encode())
        git_apply(repo, unified_diff(rel, old, new))
        assert (repo / rel).read_bytes() == new.encode(), rel
    assert unified_diff("same.go", "x\n", "x\n") == ""
    with pytest.raises(ValueError):
        unified_diff('bad"name.go', "a", "b")


# ---- CLI ------------------------------------------------------------------


def test_cli_dry_run_and_output_dir(tmp_path):
    repo = copy_fixture(tmp_path, "classical-tls")
    before = tree_digest(repo)
    r = runner.invoke(app, ["patch", str(repo), "--recipe", TLS, "--dry-run"])
    assert r.exit_code == 0
    for needle in ["proposed diff", "+\t\t\ttls.X25519MLKEM768,", "Compatibility warnings", "Verification required",
                   "Relevant standards", "Original repository unchanged: yes", "reason ", "Rollback"]:  # fmt: skip
        assert needle in r.output
    out = tmp_path / "out"
    r = runner.invoke(app, ["patch", str(repo), "-r", TLS, "--output-dir", str(out)])
    assert r.exit_code == 2 and "--approve-plan" in r.output and not out.exists()
    r = runner.invoke(app, ["patch", str(repo), "-r", TLS, "--output-dir", str(out), "--approve-plan", plan_id(repo)])
    assert r.exit_code == 0, r.output
    bundle = json.loads((out / "patch.json").read_text())
    assert bundle["diff"] == (out / "patch.diff").read_text() and (out / "rollback.diff").read_text()
    assert bundle["preview"] is False and bundle["approval"]["patch_generation_approved"] is True
    assert (out / "tests.diff").is_file() and (out / "generated_tests" / "kyberlift_pq_readiness_test.go").is_file()
    assert tree_digest(repo) == before
    # A non-empty output directory is refused rather than overwritten.
    r = runner.invoke(app, ["patch", str(repo), "-r", TLS, "--output-dir", str(out), "--approve-plan", plan_id(repo)])
    assert r.exit_code == 2 and "new or empty" in r.output


def test_cli_usage_errors(tmp_path):
    repo = str(EXAMPLES / "classical-tls")
    assert runner.invoke(app, ["patch", repo, "-r", TLS]).exit_code == 2
    assert runner.invoke(app, ["patch", repo, "-r", TLS, "--dry-run", "--output-dir", str(tmp_path)]).exit_code == 2
    assert runner.invoke(app, ["patch", repo, "-r", TLS, "--dry-run", "--approve-plan", "x"]).exit_code == 2
    assert runner.invoke(app, ["patch", repo, "-r", "nope", "--dry-run"]).exit_code == 2
    assert runner.invoke(app, ["patch", repo, "-r", TLS, "--dry-run", "--finding", "KLF-nope"]).exit_code == 2
    assert runner.invoke(app, ["patch", str(tmp_path / "missing"), "-r", TLS, "--dry-run"]).exit_code == 2
    pid = plan_id(EXAMPLES / "classical-tls")
    inside = runner.invoke(app, ["patch", repo, "-r", TLS, "--output-dir", repo + "/out", "--approve-plan", pid])
    assert inside.exit_code == 2 and "outside the repository" in inside.output
    assert not (EXAMPLES / "classical-tls" / "out").exists()
    j = runner.invoke(app, ["patch", repo, "-r", TLS, "--dry-run", "--format", "json"])
    assert j.exit_code == 0 and json.loads(j.stdout)["status"] == "PREPARED"
