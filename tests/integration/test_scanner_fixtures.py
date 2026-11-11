"""The scanner must reproduce the human labels exactly: no misses, no extras."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from kyberlift.scanner import ScanInputError, scan_path
from kyberlift.schema import DetectionKind, QuantumRelevance, RiskLevel, ScanResult

from ..conftest import EXAMPLES, REPO_ROOT

LABELS = json.loads((EXAMPLES / "expected-findings.json").read_text())["fixtures"]


def test_label_file_is_in_sync_with_markers():
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "build_expected_labels.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def test_required_fixture_categories_exist():
    required = {
        "classical-rsa-signature",
        "classical-ecdsa-signature",
        "classical-ecdh",
        "classical-tls",
        "tls-defaults",
        "hybrid-pq-tls",
        "non-crypto-names",
        "symmetric-only",
        "comments-and-strings",
        "invalid-source",
    }
    assert required <= set(LABELS)


@pytest.mark.parametrize("fixture", sorted(LABELS))
def test_fixture_matches_human_labels(fixture):
    result = scan_path(EXAMPLES / fixture)
    got = sorted((f.file_path, f.start_line, f.source_evidence.rule_id) for f in result.findings)
    want = sorted((e["file_path"], e["start_line"], e["rule_id"]) for e in LABELS[fixture]["findings"])
    assert got == want
    assert sorted(p.file_path for p in result.parse_errors) == LABELS[fixture]["parse_error_files"]


@pytest.mark.parametrize("fixture", ["non-crypto-names", "symmetric-only", "comments-and-strings", "empty-repo"])
def test_negative_fixtures_have_no_findings(fixture):
    assert scan_path(EXAMPLES / fixture).findings == []


def test_findings_carry_real_source_evidence(examples):
    for fixture in LABELS:
        for f in scan_path(examples / fixture).findings:
            lines = (examples / fixture / f.file_path).read_text().splitlines()
            assert f.source_evidence.snippet.splitlines()[0] == lines[f.start_line - 1].rstrip()
            assert 1 <= f.start_line <= f.end_line <= len(lines)


def test_import_is_not_confirmed_usage(examples):
    (f,) = scan_path(examples / "import-only").findings
    assert f.source_evidence.detection_kind is DetectionKind.IMPORT_ONLY
    assert f.risk_level is RiskLevel.INFORMATIONAL
    assert f.quantum_relevance is QuantumRelevance.NOT_DETERMINED


def test_purposes_are_distinguished(examples):
    def purposes(name):
        return {f.cryptographic_purpose.value for f in scan_path(examples / name).findings}

    assert "DIGITAL_SIGNATURE" in purposes("classical-rsa-signature")
    assert "PUBLIC_KEY_ENCRYPTION" in purposes("rsa-encryption")
    assert "DIGITAL_SIGNATURE" not in purposes("rsa-encryption")
    assert purposes("classical-ecdh") == {"KEY_ESTABLISHMENT"}
    assert purposes("mlkem-usage") == {"KEY_ENCAPSULATION"}
    assert purposes("classical-tls") == {"TLS_CONFIGURATION"}


def test_tls_default_risk_follows_go_mod(examples):
    (modern,) = scan_path(examples / "tls-defaults").findings
    (legacy,) = scan_path(examples / "legacy-toolchain-tls").findings
    (tls12,) = scan_path(examples / "tls-max-version-12").findings
    assert modern.risk_level is RiskLevel.LOW
    assert legacy.risk_level is RiskLevel.HIGH and "go 1.22" in legacy.risk_rationale
    assert tls12.risk_level is RiskLevel.HIGH and "TLS 1.3" in tls12.risk_rationale


def test_godebug_disable_is_detected(tmp_path, examples):
    shutil.copytree(examples / "tls-defaults", tmp_path / "m")
    with (tmp_path / "m" / "go.mod").open("a") as fh:
        fh.write("\ngodebug tlsmlkem=0\n")
    (f,) = scan_path(tmp_path / "m").findings
    assert f.risk_level is RiskLevel.HIGH and "tlsmlkem=0" in f.risk_rationale


def test_missing_go_mod_gives_unknown(tmp_path, examples):
    shutil.copy(examples / "tls-defaults" / "config.go", tmp_path / "config.go")
    (f,) = scan_path(tmp_path).findings
    assert f.risk_level is RiskLevel.UNKNOWN


def test_fingerprints_stable_across_scans_and_line_shifts(tmp_path, examples):
    repo = tmp_path / "repo"
    shutil.copytree(examples / "classical-rsa-signature", repo)
    first = scan_path(repo, repository_id="r")
    second = scan_path(repo, repository_id="r")
    assert first.scan_id != second.scan_id
    assert [f.finding_id for f in first.findings] == [f.finding_id for f in second.findings]
    src = repo / "main.go"
    src.write_text(src.read_text().replace("func main() {", "// shifted\n\n\nfunc main() {"))
    shifted = scan_path(repo, repository_id="r")
    assert {f.finding_id for f in shifted.findings} == {f.finding_id for f in first.findings}
    assert [f.start_line for f in shifted.findings] != [f.start_line for f in first.findings]


def test_identical_statements_get_distinct_ids(tmp_path):
    (tmp_path / "a.go").write_text(
        'package p\nimport "crypto/rsa"\nfunc f() {\n'
        "\trsa.SignPSS(nil, nil, 0, nil, nil)\n\trsa.SignPSS(nil, nil, 0, nil, nil)\n}\n"
    )
    ids = [f.finding_id for f in scan_path(tmp_path).findings]
    assert len(ids) == 2 and len(set(ids)) == 2


def test_result_round_trips_through_json(examples):
    result = scan_path(examples / "classical-tls")
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
    assert "does not prove the absence" in result.coverage_notice


def test_invalid_source_is_reported_not_fatal(examples):
    result = scan_path(examples / "invalid-source")
    assert result.stats.parse_errors == 2
    (f,) = result.findings
    assert f.source_evidence.attributes["partial_parse"] is True


def test_large_files_and_ignored_dirs_are_skipped(tmp_path):
    (tmp_path / "vendor").mkdir()
    code = 'package p\nimport "crypto/rsa"\nfunc f() { rsa.SignPSS(nil, nil, 0, nil, nil) }\n'
    (tmp_path / "vendor" / "v.go").write_text(code)
    (tmp_path / "big.go").write_text(code + "//" + "x" * 5000)
    result = scan_path(tmp_path, max_file_size=1000)
    assert result.findings == [] and result.stats.files_skipped == 1 and result.stats.dirs_skipped == 1


def test_symlink_escape_is_not_followed(tmp_path):
    outside, repo = tmp_path / "outside", tmp_path / "repo"
    outside.mkdir()
    repo.mkdir()
    (outside / "s.go").write_text('package p\nimport "crypto/rsa"\nfunc f() { rsa.SignPSS(nil, nil, 0, nil, nil) }\n')
    (repo / "link.go").symlink_to(outside / "s.go")
    (repo / "dirlink").symlink_to(outside, target_is_directory=True)
    result = scan_path(repo)
    assert result.findings == []
    assert [s.reason for s in result.skipped_files] == ["symlink not followed"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses file permissions")
def test_unreadable_file_is_recorded(tmp_path):
    f = tmp_path / "secret.go"
    f.write_text("package p\n")
    f.chmod(0)
    try:
        result = scan_path(tmp_path)
    finally:
        f.chmod(0o600)
    assert result.stats.files_skipped == 1 and "unreadable" in result.skipped_files[0].reason


def test_bad_targets(tmp_path):
    with pytest.raises(ScanInputError, match="does not exist"):
        scan_path(tmp_path / "nope")
    file_target = tmp_path / "f.go"
    file_target.write_text("package p\n")
    with pytest.raises(ScanInputError, match="not a directory"):
        scan_path(file_target)


def test_fixtures_compile(examples):
    """Fixtures (except the deliberately invalid one) are real, buildable Go."""
    for d in sorted(Path(examples).iterdir()):
        if not (d / "go.mod").exists() or d.name == "invalid-source":
            continue
        proc = subprocess.run(
            ["go", "build", "-o", os.devnull, "./..."],
            cwd=d,
            capture_output=True,
            text=True,
            env={**os.environ, "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local"},
        )
        assert proc.returncode == 0, f"{d.name}: {proc.stderr}"
