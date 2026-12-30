"""The scan outputs and gate that CI uses: SARIF, a Markdown summary, --baseline, --skip-test-code
and --fail-on."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from kyberlift.cli.main import app
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[2]
NEW_KEY = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "def make():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    dst = tmp_path / "repo"
    shutil.copytree(ROOT / "examples" / "polyglot", dst)
    return dst


def run(*args: str) -> tuple[int, str]:
    r = CliRunner().invoke(app, ["scan", *args])
    return r.exit_code, r.stdout


def test_sarif_has_one_result_per_finding_with_a_stable_fingerprint(repo):
    code, out = run(str(repo), "-f", "sarif", "--exit-zero")
    assert code == 0
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    (run_,) = sarif["runs"]
    driver = run_["tool"]["driver"]
    assert driver["name"] == "Kyberlift"
    results = run_["results"]
    _, js = run(str(repo), "-f", "json", "--exit-zero")
    findings = [f for f in json.loads(js)["findings"] if f["risk_level"] != "INFORMATIONAL"]
    assert len(results) == len(findings) > 0
    assert {r["ruleId"] for r in results} == {r["id"] for r in driver["rules"]}
    by_fp = {f["fingerprint"]: f for f in findings}
    for r in results:
        f = by_fp[r["partialFingerprints"]["kyberliftFingerprint/v1"]]
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == f["file_path"]
        assert loc["region"]["startLine"] == f["start_line"]
        assert r["level"] == {"HIGH": "error", "MEDIUM": "warning", "UNKNOWN": "warning"}.get(f["risk_level"], "note")


def test_baseline_reports_only_what_is_new_and_ignores_moved_lines(repo, tmp_path):
    base = tmp_path / "base.json"
    assert run(str(repo), "-f", "json", "-o", str(base), "--exit-zero")[0] == 0
    # Shift every existing finding down a line: nothing becomes new.
    for p in repo.rglob("*.py"):
        p.write_text("\n" + p.read_text())
    code, out = run(str(repo), "-f", "json", "--baseline", str(base))
    assert code == 0 and json.loads(out)["findings"] == []
    # Add a new RSA key: only it is reported, and the default gate fails on it.
    (repo / "billing" / "keys.py").write_text(NEW_KEY)
    code, out = run(str(repo), "-f", "json", "--baseline", str(base))
    result = json.loads(out)
    assert code == 1
    assert [(f["file_path"], f["algorithm"]) for f in result["findings"]] == [("billing/keys.py", "RSA")]
    assert result["stats"]["findings_total"] == 1


def test_skip_test_code_leaves_out_test_findings(repo):
    (repo / "tests").mkdir()
    (repo / "tests" / "fixtures.py").write_text(NEW_KEY)
    _, with_tests = run(str(repo), "-f", "json", "--exit-zero")
    _, without = run(str(repo), "-f", "json", "--exit-zero", "--skip-test-code")
    paths = lambda out: {f["file_path"] for f in json.loads(out)["findings"]}  # noqa: E731
    assert "tests/fixtures.py" in paths(with_tests)
    assert "tests/fixtures.py" not in paths(without)
    assert json.loads(without)["stats"]["findings_total"] == len(json.loads(without)["findings"])


@pytest.mark.parametrize(("fail_on", "code"), [("critical", 0), ("high", 1), ("unknown", 1), ("low", 1), ("never", 0)])
def test_fail_on_sets_the_level_that_fails(repo, fail_on, code):
    # polyglot has HIGH, MEDIUM and UNKNOWN findings and nothing CRITICAL.
    assert run(str(repo), "-f", "json", "--fail-on", fail_on)[0] == code


def test_markdown_summary_links_to_the_source_and_says_when_nothing_is_new(repo, tmp_path):
    _, md = run(str(repo), "-f", "markdown", "--exit-zero", "--link-base", "https://github.com/o/r/blob/abc/")
    assert md.startswith("### Kyberlift scan")
    assert "](https://github.com/o/r/blob/abc/gateway/tls.go#L" in md
    base = tmp_path / "base.json"
    run(str(repo), "-f", "json", "-o", str(base), "--exit-zero")
    _, md = run(str(repo), "-f", "markdown", "--baseline", str(base))
    assert "### Kyberlift: new findings" in md and "Nothing new since the base." in md


@pytest.mark.parametrize("content", [None, "not json", json.dumps({"tool": "other", "findings": []})])
def test_a_bad_baseline_is_a_usage_error(repo, tmp_path, content):
    base = tmp_path / "base.json"
    if content is not None:
        base.write_text(content)
    r = CliRunner().invoke(app, ["scan", str(repo), "--baseline", str(base)])
    assert r.exit_code == 2
    assert "Baseline file" in r.output


def test_text_report_lists_library_imports_once_per_library(repo):
    for i in range(5):
        (repo / "billing" / f"only_import_{i}.py").write_text("import cryptography.hazmat.primitives.asymmetric.rsa\n")
    code, out = run(str(repo), "--exit-zero")
    assert code == 0
    assert "Crypto libraries imported with no use found (5 files, INFORMATIONAL):" in out
    assert out.count("only_import_") == 3  # three examples, then "and 2 more"
    assert "and 2 more" in out
    _, js = run(str(repo), "-f", "json", "--exit-zero")
    assert sum(f["source_evidence"]["rule_id"] == "py-import-only" for f in json.loads(js)["findings"]) == 5


def test_sarif_rule_titles_say_what_was_found(repo):
    _, out = run(str(repo), "-f", "sarif", "--exit-zero")
    titles = {r["id"]: r["shortDescription"]["text"] for r in json.loads(out)["runs"][0]["tool"]["driver"]["rules"]}
    assert titles["py-rsa-keygen"] == "An RSA key pair is generated (quantum-vulnerable)"
    assert all(not t.startswith("Quantum-vulnerable or unresolved") for t in titles.values())
