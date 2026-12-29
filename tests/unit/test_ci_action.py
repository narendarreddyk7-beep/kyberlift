"""The decisions the GitHub Action makes after scanning (packages/kyberlift/cli/ci.py)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from kyberlift.cli import ci
from kyberlift.scanner import scan_path

ROOT = Path(__file__).resolve().parents[2]
NEW_KEY = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "def make():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


@pytest.fixture
def scans(tmp_path: Path) -> tuple[Path, Path]:
    """A base scan of the polyglot example and a head scan with one new RSA key in it."""
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "examples" / "polyglot", repo)
    base = tmp_path / "base.json"
    base.write_text(scan_path(repo).model_dump_json())
    (repo / "billing" / "keys.py").write_text(NEW_KEY)
    head = tmp_path / "head.json"
    head.write_text(scan_path(repo).model_dump_json())
    return head, base


def go(head: Path, base: Path | None, out: Path, **kw):  # type: ignore[no-untyped-def]
    opts = {"fail_on": "unknown", "gate": "new", "link_base": None, "root_prefix": ""} | kw
    return ci.run(head, base, out, **opts)


def test_a_pull_request_that_adds_a_risky_key_fails_and_says_where(scans, tmp_path):
    head, base = scans
    code, outputs, notes = go(head, base, tmp_path / "out")
    assert code == 1
    assert outputs["new-findings"] == "1" and outputs["failing-findings"] == "1"
    assert outputs["compared-with-base"] == "true"
    assert len(notes) == 1 and notes[0].startswith("::warning file=billing/keys.py,line=3,")  # UNKNOWN: a warning
    summary = (tmp_path / "out" / "kyberlift-summary.md").read_text()
    assert summary.startswith("### Kyberlift: new in this pull request")
    assert "billing/keys.py:3" in summary and "<details>" in summary
    new = json.loads((tmp_path / "out" / "kyberlift-new.json").read_text())
    assert [f["file_path"] for f in new["findings"]] == ["billing/keys.py"]


def test_existing_findings_do_not_fail_a_pull_request(scans, tmp_path):
    _, base = scans
    code, outputs, _ = go(base, base, tmp_path / "out")
    assert code == 0 and outputs["new-findings"] == "0" and outputs["failing-findings"] == "0"
    assert "Nothing new since the base." in (tmp_path / "out" / "kyberlift-summary.md").read_text()


def test_without_a_base_the_new_gate_only_reports(scans, tmp_path):
    head, _ = scans
    code, outputs, notes = go(head, None, tmp_path / "out")
    assert code == 0
    assert outputs["new-findings"] == "" and outputs["compared-with-base"] == "false"
    assert notes  # the existing findings are still annotated


def test_gate_all_judges_every_finding(scans, tmp_path):
    head, _ = scans
    code, outputs, _ = go(head, None, tmp_path / "out", gate="all")
    assert code == 1 and outputs["failing-findings"] == "10"  # polyglot's 9 that need attention, and the new key


# The new key is rated UNKNOWN: its use cannot be determined from the code.
@pytest.mark.parametrize(("fail_on", "code"), [("critical", 0), ("high", 0), ("unknown", 1), ("low", 1), ("never", 0)])
def test_fail_on_threshold(scans, tmp_path, fail_on, code):
    head, base = scans
    assert go(head, base, tmp_path / "out", fail_on=fail_on)[0] == code


def test_paths_are_repository_paths_when_a_subdirectory_is_scanned(scans, tmp_path):
    head, base = scans
    _, outputs, notes = go(head, base, tmp_path / "out", root_prefix="services/api/")
    assert notes[0].startswith("::warning file=services/api/billing/keys.py,")
    sarif = json.loads(Path(outputs["sarif-file"]).read_text())
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]}
    assert "services/api/billing/keys.py" in uris and all(u.startswith("services/api/") for u in uris)


def test_annotation_text_is_escaped():
    assert ci._escape("50% done\nnext") == "50%25 done%0Anext"
    assert ci._escape_property("a:b,c") == "a%3Ab%2Cc"


def test_main_writes_the_job_summary_and_outputs(scans, tmp_path, monkeypatch, capsys):
    head, base = scans
    summary, output = tmp_path / "summary.md", tmp_path / "output.txt"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    code = ci.main(["--head", str(head), "--base", str(base), "--out-dir", str(tmp_path / "out")])
    assert code == 1
    assert summary.read_text().startswith("### Kyberlift: new in this pull request")
    assert "new-findings=1\n" in output.read_text()
    printed = capsys.readouterr().out
    assert "::warning file=billing/keys.py" in printed and "introduced by this change" in printed


def test_main_reports_a_broken_scan_file_as_an_error(tmp_path, capsys):
    bad = tmp_path / "head.json"
    bad.write_text("{}")
    assert ci.main(["--head", str(bad), "--out-dir", str(tmp_path / "out")]) == 2
    assert "::error title=Kyberlift::" in capsys.readouterr().out
