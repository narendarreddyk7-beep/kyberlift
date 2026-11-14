"""Verifier: real builds and tests on trusted fixtures; everything else is blocked or reported honestly."""

import json
import shutil
from pathlib import Path

import kyberlift.verifier.engine as engine
import pytest
from kyberlift.cli.main import app
from kyberlift.migration_planner import build_plan
from kyberlift.patch_engine import generate_patch, tree_digest, write_artifacts
from kyberlift.scanner import scan_path
from kyberlift.scanner.go_analyzer import ANALYZER_ENV, ensure_analyzer
from kyberlift.schema import MigrationStatus
from kyberlift.verifier import VerificationStatus, VerifyUsageError, verify_patch
from typer.testing import CliRunner

from ..conftest import EXAMPLES

runner = CliRunner()
TLS, MOD = "go-tls-pq-readiness", "go-toolchain-pq-readiness"


def prepare(tmp_path: Path, repo: Path, recipe: str) -> Path:
    patch = generate_patch(repo, recipe, approved_plan_id=build_plan(scan_path(repo)).plan_id)
    out = tmp_path / f"patch-{recipe}"
    write_artifacts(patch, out)
    return out


def fixture_copy(tmp_path: Path, name: str) -> Path:
    repo = tmp_path / name
    shutil.copytree(EXAMPLES / name, repo)
    return repo


def steps(v) -> dict[str, str]:
    return {s.name: s.status.value for s in v.steps}


def test_tls_patch_is_verified_with_real_builds_and_handshakes(tmp_path):
    repo = fixture_copy(tmp_path, "classical-tls")
    before = tree_digest(repo)
    v = verify_patch(repo, prepare(tmp_path, repo, TLS))
    assert v.status is VerificationStatus.PASSED and v.state is MigrationStatus.VERIFIED, v.summary
    assert tree_digest(repo) == before  # verification never touches the repository
    s = steps(v)
    for name in ["inputs", "trust", "baseline-build", "apply-patch", "patched-content", "format", "build", "vet",
                 "migration-tests", "interoperability", "tests-detect-the-change", "behaviour-preserved"]:  # fmt: skip
        assert s[name] == "PASSED", name
    assert s["existing-tests"] == "NOT_RUN"  # the fixture has no tests; that is said, not hidden
    assert all(t.outcome == "pass" for t in v.migration_tests) and len(v.migration_tests) == 13
    failing_before = {t.name for t in v.baseline_generated_tests if t.outcome == "fail"}
    assert "TestKyberlift_ServerConfig_NegotiatesHybridWithHybridOnlyPeer" in failing_before
    assert set(v.snapshot_differences.values().__iter__().__next__()) == {"CurvePreferences"}
    assert v.environment.trusted_fixture == "classical-tls" and v.environment.go_version.startswith("go1.")
    assert "not a security sandbox" in v.environment.isolation
    names = {a.name for a in v.artifacts}
    assert {"patch.diff", "rollback.diff", "patch.json", "tests.diff"} <= names and all(
        len(a.sha256) == 64 for a in v.artifacts
    )
    assert "says nothing about real remote peers" in v.summary


def test_unwritable_home_cache_falls_back_to_a_private_go_cache(tmp_path, monkeypatch):
    # A container whose home directory is a tmpfs owned by root: Go cannot create its build cache
    # there. That must not be reported as "the original source does not build".
    repo = fixture_copy(tmp_path, "classical-tls")
    patch = prepare(tmp_path, repo, TLS)
    # As in the container image: the analyzer is prebuilt, so nothing else needs the home cache.
    monkeypatch.setenv(ANALYZER_ENV, str(ensure_analyzer()))
    home = tmp_path / "home"
    home.mkdir()
    (home / ".cache").write_text("a file where the cache directory would go\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("GOCACHE", raising=False)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    assert engine._env(scratch)["GOCACHE"] == str(scratch / "gocache")
    v = verify_patch(repo, patch)
    assert v.status is VerificationStatus.PASSED, v.summary


def test_writable_home_cache_is_left_alone(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("GOCACHE", raising=False)
    assert "GOCACHE" not in engine._env(tmp_path)


def test_toolchain_patch_is_verified(tmp_path):
    repo = fixture_copy(tmp_path, "legacy-toolchain-tls")
    v = verify_patch(repo, prepare(tmp_path, repo, MOD))
    assert v.status is VerificationStatus.PASSED, [
        (s.name, s.detail, s.output_tail) for s in v.steps if s.status.value != "PASSED"
    ]
    assert v.snapshot_differences == {}  # only go.mod changed; no TLS setting differs
    assert steps(v)["tests-detect-the-change"] == "PASSED"


def test_other_code_is_blocked_before_anything_runs(tmp_path, monkeypatch):
    repo = fixture_copy(tmp_path, "classical-tls")
    (repo / "extra.go").write_text("package tlsconf\n")  # no longer identical to a bundled fixture
    patch_dir = prepare(tmp_path, repo, TLS)
    monkeypatch.setattr(engine.subprocess, "run", lambda *a, **k: pytest.fail(f"a command was started: {a}"))
    monkeypatch.setattr(engine.shutil, "which", lambda name: None)
    v = verify_patch(repo, patch_dir)
    assert v.status is VerificationStatus.BLOCKED and v.state is MigrationStatus.BLOCKED
    assert "execution of this source is disabled" in v.blocked_reason and steps(v) == {
        "inputs": "PASSED",
        "trust": "FAILED",
    }
    assert v.migration_tests == []


def test_tampered_or_stale_inputs_are_blocked(tmp_path):
    repo = fixture_copy(tmp_path, "classical-tls")
    patch_dir = prepare(tmp_path, repo, TLS)
    diff = patch_dir / "patch.diff"
    original = diff.read_text()
    diff.write_text(original.replace("tls.X25519MLKEM768,", "tls.CurveP521,"))
    v = verify_patch(repo, patch_dir)
    assert v.status is VerificationStatus.BLOCKED and "does not match the hash" in v.blocked_reason
    diff.write_text(original)
    (repo / "server.go").write_text((repo / "server.go").read_text() + "\n// edited after the patch was made\n")
    v = verify_patch(repo, patch_dir)
    assert v.status is VerificationStatus.BLOCKED and "differs from the revision" in v.blocked_reason


def trust_everything(monkeypatch):
    monkeypatch.setattr(engine, "trusted_fixture_name", lambda root: "test-only")


def test_failing_existing_test_means_failed_not_verified(tmp_path, monkeypatch):
    trust_everything(monkeypatch)
    repo = fixture_copy(tmp_path, "classical-tls")
    (repo / "pin_test.go").write_text(
        'package tlsconf\n\nimport (\n\t"crypto/tls"\n\t"testing"\n)\n\n'
        "func TestExactlyTwoGroups(t *testing.T) {\n\tif n := len(ServerConfig(tls.Certificate{}).CurvePreferences); n != 2 {\n"
        '\t\tt.Fatalf("got %d groups", n)\n\t}\n}\n'
    )
    v = verify_patch(repo, prepare(tmp_path, repo, TLS))
    assert v.status is VerificationStatus.FAILED and v.state is MigrationStatus.VERIFICATION_FAILED
    assert steps(v)["existing-tests"] == "FAILED" and "TestExactlyTwoGroups" in v.summary + str(
        [s.detail for s in v.steps]
    )
    assert steps(v)["baseline-existing-tests"] == "PASSED"  # it passed before the patch


def test_patch_without_generated_tests_is_partial(tmp_path, monkeypatch):
    trust_everything(monkeypatch)
    (tmp_path / "r").mkdir()
    repo = tmp_path / "r"
    (repo / "go.mod").write_text("module example.test/m\n\ngo 1.24\n")
    (repo / "c.go").write_text(
        'package p\n\nimport "crypto/tls"\n\ntype opts struct{}\n\n'
        "func build(o opts) *tls.Config {\n\treturn &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n}\n"
    )
    v = verify_patch(repo, prepare(tmp_path, repo, TLS))
    assert v.status is VerificationStatus.PARTIAL and v.state is MigrationStatus.VERIFICATION_PENDING
    assert steps(v)["build"] == "PASSED" and steps(v)["migration-tests"] == "NOT_RUN"
    assert "did not run: migration-tests" in v.summary


def test_broken_baseline_is_blocked(tmp_path, monkeypatch):
    trust_everything(monkeypatch)
    repo = fixture_copy(tmp_path, "classical-tls")
    (repo / "broken_test.go").write_text(
        'package tlsconf\n\nimport "testing"\n\nfunc TestAlwaysFails(t *testing.T) { t.Fatal("pre-existing") }\n'
    )
    v = verify_patch(repo, prepare(tmp_path, repo, TLS))
    assert v.status is VerificationStatus.BLOCKED and "before the patch" in v.blocked_reason


def test_cli_verify(tmp_path):
    repo = fixture_copy(tmp_path, "classical-tls")
    patch_dir = prepare(tmp_path, repo, TLS)
    evidence = tmp_path / "evidence.json"
    r = runner.invoke(app, ["verify", str(repo), "--patch-dir", str(patch_dir), "-o", str(evidence)])
    assert r.exit_code == 0 and "[PASSED]" in r.output and "Artifact hashes" in r.output
    data = json.loads(evidence.read_text())
    assert data["status"] == "PASSED" and data["patch_sha256"] and data["environment"]["go_version"]
    (repo / "extra.go").write_text("package tlsconf\n")
    blocked = runner.invoke(app, ["verify", str(repo), "--patch-dir", str(patch_dir)])
    assert blocked.exit_code == 4 and "BLOCKED" in blocked.output
    assert runner.invoke(app, ["verify", str(repo), "--patch-dir", str(tmp_path / "nope")]).exit_code == 2
    with pytest.raises(VerifyUsageError):
        verify_patch(tmp_path / "missing", patch_dir)
