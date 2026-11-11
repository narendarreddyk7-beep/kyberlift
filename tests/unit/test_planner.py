import hashlib
import shutil
from pathlib import Path

import pytest
from kyberlift.cli.main import app
from kyberlift.migration_planner import ALLOWED, InvalidTransition, build_plan, transition
from kyberlift.recipe_engine import CheckStatus, has_checker, load_recipes
from kyberlift.scanner import scan_path
from kyberlift.schema import MigrationStatus as M
from typer.testing import CliRunner

from ..conftest import EXAMPLES

runner = CliRunner()
REQUIRED_STATES = {
    "DISCOVERED", "CLASSIFIED", "NEEDS_CONTEXT", "READY_FOR_REVIEW", "PATCH_PREPARED", "VERIFICATION_PENDING",
    "VERIFIED", "VERIFICATION_FAILED", "PULL_REQUEST_OPENED", "APPROVED", "MERGED", "BLOCKED",
}  # fmt: skip


def plan_for(path: Path):
    return build_plan(scan_path(path))


def tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        h.update(str(f.relative_to(root)).encode() + f.read_bytes())
    return h.hexdigest()


def write_module(tmp_path: Path, go: str, body: str, extra_mod: str = "", name: str = "config.go") -> Path:
    (tmp_path / "go.mod").write_text(f"module example.test/m\n\ngo {go}\n{extra_mod}")
    (tmp_path / name).write_text('package p\n\nimport "crypto/tls"\n\n' + body)
    return tmp_path


PINNED = "var C = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n"
DEFAULTS = "var C = &tls.Config{MinVersion: tls.VersionTLS12}\n"


# ---- state machine ------------------------------------------------------


def test_state_machine_covers_every_required_state():
    assert REQUIRED_STATES <= {s.value for s in ALLOWED}
    assert set(ALLOWED) == set(M)


def test_happy_path_is_allowed_step_by_step():
    path = [M.DISCOVERED, M.CLASSIFIED, M.READY_FOR_REVIEW, M.PATCH_PREPARED, M.VERIFICATION_PENDING, M.VERIFIED,
            M.PULL_REQUEST_OPENED, M.APPROVED, M.MERGED]  # fmt: skip
    for a, b in zip(path, path[1:], strict=False):
        assert transition(a, b) is b


@pytest.mark.parametrize(
    ("src", "dst"),
    [
        (M.READY_FOR_REVIEW, M.VERIFIED),  # cannot skip patch + verification
        (M.PATCH_PREPARED, M.PULL_REQUEST_OPENED),  # cannot open a PR for an unverified patch
        (M.VERIFICATION_FAILED, M.PULL_REQUEST_OPENED),
        (M.VERIFICATION_FAILED, M.VERIFIED),
        (M.VERIFIED, M.MERGED),  # cannot merge without PR and approval
        (M.PULL_REQUEST_OPENED, M.MERGED),
        (M.DISCOVERED, M.PATCH_PREPARED),
        (M.MERGED, M.DISCOVERED),
    ],
)
def test_unsafe_shortcuts_are_rejected(src, dst):
    with pytest.raises(InvalidTransition):
        transition(src, dst)


# ---- recipes ------------------------------------------------------------


def test_recipes_define_every_required_field_and_have_checkers():
    recipes = load_recipes()
    assert set(recipes) == {"go-tls-pq-readiness", "go-toolchain-pq-readiness"}
    for r in recipes.values():
        assert has_checker(r.recipe_id)
        assert all([r.name, r.description, r.supported_languages, r.supported_library_versions, r.preconditions,
                    r.transformation.summary, r.expected_security_property, r.compatibility_requirements,
                    r.verification_steps, r.rollback_instructions, r.limitations])  # fmt: skip
        text = r.model_dump_json().lower()
        assert "does not guarantee" in text
        assert not any(b in text for b in ["quantum-proof", "quantum-safe guarantee", "fips-validated", "certified"])


# ---- planning -----------------------------------------------------------


def test_classical_tls_plan():
    p = plan_for(EXAMPLES / "classical-tls")
    assert [(i.file_path, i.start_line, i.recipe_id, i.state) for i in p.items] == [
        ("client.go", 8, "go-tls-pq-readiness", M.READY_FOR_REVIEW),  # assignment resolved to its literal on line 7
        ("server.go", 12, "go-tls-pq-readiness", M.READY_FOR_REVIEW),
    ]
    for item in p.items:
        assert all(r.status is CheckStatus.SATISFIED for r in item.preconditions) and item.blocking_reasons == []
        assert item.affected_files == [item.file_path] and item.tests_required and item.rollback
    client_tls13 = next(r for r in p.items[0].preconditions if r.id == "tls13-allowed")
    assert (
        "literal at line 7" in client_tls13.detail and "aliases or other files are not tracked" in client_tls13.detail
    )
    assert p.not_requiring_migration == 0 and p.expert_review == []
    assert p.approvals.patch_generation_approved is False and p.approvals.patch_application_approved is False


def test_groups_assigned_after_the_literal():
    p = plan_for(EXAMPLES / "tls-conditional-groups")
    states = {i.start_line: (i.state, [b.split(":")[0] for b in i.blocking_reasons]) for i in p.items}
    assert states == {
        11: (M.READY_FOR_REVIEW, []),  # conditional assignment, receiver literal known
        19: (M.NEEDS_CONTEXT, ["tls13-allowed"]),  # configuration passed in as a parameter
        25: (M.BLOCKED, ["tls13-allowed"]),  # MaxVersion assigned to TLS 1.2 after the literal
    }
    (literal,) = p.expert_review  # its default groups apply only on some paths
    assert (literal.start_line, literal.state, literal.risk_level.value) == (9, M.NEEDS_CONTEXT, "UNKNOWN")


def test_unevaluated_max_version_is_needs_context(tmp_path):
    body = "var C = &tls.Config{MaxVersion: limit(), CurvePreferences: []tls.CurveID{tls.CurveP256}}\n"
    (item,) = plan_for(write_module(tmp_path, "1.24", body + "\nfunc limit() uint16 { return 0 }\n")).items
    assert item.state is M.NEEDS_CONTEXT and item.blocking_reasons[0].startswith("tls13-allowed")
    (tmp_path / "d").mkdir()
    defaults = "var C = &tls.Config{MaxVersion: limit()}\n\nfunc limit() uint16 { return 0 }\n"
    p = plan_for(write_module(tmp_path / "d", "1.24", defaults))
    assert p.items == [] and [e.risk_level.value for e in p.expert_review] == ["UNKNOWN"]


def test_toolchain_recipe_plan():
    (item,) = plan_for(EXAMPLES / "legacy-toolchain-tls").items
    assert (item.recipe_id, item.state, item.affected_files) == (
        "go-toolchain-pq-readiness",
        M.READY_FOR_REVIEW,
        ["go.mod"],
    )


def test_modern_defaults_and_pq_usage_need_no_plan():
    for name in ["tls-defaults", "hybrid-pq-tls", "mlkem-usage", "symmetric-only", "import-only"]:
        p = plan_for(EXAMPLES / name)
        assert p.items == [] and p.expert_review == []


def test_unsupported_findings_go_to_expert_review_without_a_recipe():
    p = plan_for(EXAMPLES / "classical-rsa-signature")
    assert p.items == [] and len(p.expert_review) == 3
    by_state = {e.algorithm: e.state for e in p.expert_review}
    assert by_state == {"RSA": M.NEEDS_CONTEXT, "RSA-PKCS1v15": M.CLASSIFIED}
    assert all("expert review" in e.reason for e in p.expert_review if e.state is M.CLASSIFIED)
    for name in ["classical-ecdh", "rsa-encryption", "x509-certificate", "tls-dynamic-groups", "tls-max-version-12"]:
        p = plan_for(EXAMPLES / name)
        assert p.items == [] and p.expert_review


def test_tls_recipe_blocked_by_old_go_line(tmp_path):
    (item,) = plan_for(write_module(tmp_path, "1.22", PINNED)).items
    assert item.recipe_id == "go-tls-pq-readiness" and item.state is M.BLOCKED
    assert any(b.startswith("go-line-supports-hybrid") and "1.22" in b for b in item.blocking_reasons)


def test_tls_recipe_blocked_by_tls12_cap_godebug_and_test_files(tmp_path):
    capped = "var C = &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}}\n"
    (tmp_path / "a").mkdir()
    (a,) = plan_for(write_module(tmp_path / "a", "1.24", capped)).items
    assert a.state is M.BLOCKED and any(b.startswith("tls13-allowed") for b in a.blocking_reasons)
    (tmp_path / "b").mkdir()
    (b,) = plan_for(write_module(tmp_path / "b", "1.24", PINNED, "\ngodebug tlsmlkem=0\n")).items
    assert b.state is M.BLOCKED and any(x.startswith("hybrid-not-disabled") for x in b.blocking_reasons)
    (tmp_path / "c").mkdir()
    (c,) = plan_for(write_module(tmp_path / "c", "1.24", PINNED, name="config_test.go")).items
    assert c.state is M.BLOCKED and any(x.startswith("not-test-code") for x in c.blocking_reasons)


def test_missing_go_mod_is_needs_context_not_assumed(tmp_path):
    (tmp_path / "config.go").write_text('package p\n\nimport "crypto/tls"\n\n' + PINNED)
    (item,) = plan_for(tmp_path).items
    assert item.state is M.NEEDS_CONTEXT
    assert [r.status for r in item.preconditions if r.id == "go-line-supports-hybrid"] == [CheckStatus.UNKNOWN]


def test_toolchain_recipe_blocked_by_old_toolchain_line(tmp_path):
    (item,) = plan_for(write_module(tmp_path, "1.22", DEFAULTS, "toolchain go1.22.5\n")).items
    assert item.state is M.BLOCKED and any("toolchain go1.22.5" in b for b in item.blocking_reasons)


def test_planning_never_modifies_the_repository(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(EXAMPLES / "classical-tls", repo)
    before = tree_digest(repo)
    build_plan(scan_path(repo))
    assert runner.invoke(app, ["plan", str(repo)]).exit_code == 0
    assert tree_digest(repo) == before


def test_plan_id_is_stable_and_changes_with_content(tmp_path):
    a, b = plan_for(EXAMPLES / "classical-tls"), plan_for(EXAMPLES / "classical-tls")
    assert a.plan_id == b.plan_id and a.plan_id.startswith("KLP-")
    assert plan_for(EXAMPLES / "legacy-toolchain-tls").plan_id != a.plan_id


# ---- CLI ----------------------------------------------------------------


def test_cli_plan_text_and_json(tmp_path):
    r = runner.invoke(app, ["plan", str(EXAMPLES / "classical-tls")])
    assert r.exit_code == 0
    for needle in ["READY_FOR_REVIEW", "preconditions", "tests that must pass", "depends on other systems", "rollback",
                   "This plan changes nothing", "second, separate approval"]:  # fmt: skip
        assert needle in r.output
    out = tmp_path / "plan.json"
    r = runner.invoke(app, ["plan", str(EXAMPLES / "classical-tls"), "--format", "json", "-o", str(out)])
    assert r.exit_code == 0 and '"patch_generation_approved": false' in out.read_text()
    assert runner.invoke(app, ["plan"]).exit_code == 2
    assert runner.invoke(app, ["plan", str(tmp_path / "missing")]).exit_code == 2


def test_cli_recipes():
    r = runner.invoke(app, ["recipes"])
    assert r.exit_code == 0 and "go-tls-pq-readiness" in r.output and "go-toolchain-pq-readiness" in r.output
    assert '"rollback_instructions"' in runner.invoke(app, ["recipes", "go-tls-pq-readiness"]).output
    assert runner.invoke(app, ["recipes", "nope"]).exit_code == 2
