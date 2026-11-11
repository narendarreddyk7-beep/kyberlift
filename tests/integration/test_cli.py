import json

from kyberlift.cli.main import app
from typer.testing import CliRunner

from ..conftest import EXAMPLES

runner = CliRunner()


def test_scan_text_output_explains_findings():
    r = runner.invoke(app, ["scan", str(EXAMPLES / "classical-tls")])
    assert r.exit_code == 1
    assert "server.go:12-15" in r.output and "client.go:8" in r.output
    assert "TLS_CONFIGURATION" in r.output and "tls.CurveP256" in r.output
    assert "why " in r.output and "next step" in r.output
    assert "does not prove the absence" in r.output


def test_scan_json_to_stdout_is_pure_json():
    r = runner.invoke(app, ["scan", str(EXAMPLES / "classical-rsa-signature"), "--format", "json"])
    assert r.exit_code == 1
    data = json.loads(r.stdout)
    assert data["stats"]["findings_total"] == 3
    required = {
        "finding_id",
        "repository_id",
        "scan_id",
        "file_path",
        "start_line",
        "end_line",
        "algorithm",
        "cryptographic_purpose",
        "library",
        "source_evidence",
        "quantum_relevance",
        "risk_level",
        "confidence",
        "recommended_next_step",
        "migration_status",
    }
    assert required <= set(data["findings"][0])


def test_scan_json_to_file(tmp_path):
    out = tmp_path / "findings.json"
    r = runner.invoke(
        app,
        ["scan", str(EXAMPLES / "classical-tls"), "--format", "json", "--output", str(out), "--repository-id", "demo"],
    )
    assert r.exit_code == 1
    data = json.loads(out.read_text())
    assert data["repository_id"] == "demo" and len(data["findings"]) == 2
    assert r.stdout == ""


def test_exit_codes():
    assert runner.invoke(app, ["scan", str(EXAMPLES / "symmetric-only")]).exit_code == 0
    assert runner.invoke(app, ["scan", str(EXAMPLES / "mlkem-usage")]).exit_code == 0
    assert runner.invoke(app, ["scan", str(EXAMPLES / "hybrid-pq-tls")]).exit_code == 0
    assert runner.invoke(app, ["scan", str(EXAMPLES / "classical-ecdh")]).exit_code == 1
    assert runner.invoke(app, ["scan", str(EXAMPLES / "classical-ecdh"), "--exit-zero"]).exit_code == 0


def test_empty_repository():
    r = runner.invoke(app, ["scan", str(EXAMPLES / "empty-repo")])
    assert r.exit_code == 0 and "No supported cryptographic patterns were detected" in r.output


def test_usage_errors(tmp_path):
    missing = runner.invoke(app, ["scan", str(tmp_path / "missing")])
    assert missing.exit_code == 2 and "does not exist" in missing.output
    f = tmp_path / "x.go"
    f.write_text("package p\n")
    assert runner.invoke(app, ["scan", str(f)]).exit_code == 2
    assert runner.invoke(app, ["scan"]).exit_code == 2
    assert runner.invoke(app, ["scan", str(tmp_path), "--format", "xml"]).exit_code == 2
    assert runner.invoke(app, ["scan", str(tmp_path), "--max-file-size", "0"]).exit_code == 2
    bad_out = runner.invoke(app, ["scan", str(tmp_path), "--output", str(tmp_path / "no" / "dir" / "o.json")])
    assert bad_out.exit_code == 2 and "does not exist" in bad_out.output
    assert runner.invoke(app, ["scan", str(tmp_path), "--output", str(tmp_path)]).exit_code == 2


def test_analyzer_failure_is_exit_3(tmp_path, monkeypatch):
    monkeypatch.setenv("KYBERLIFT_GO_ANALYZER", str(tmp_path / "not-there"))
    r = runner.invoke(app, ["scan", str(tmp_path)])
    assert r.exit_code == 3 and "KYBERLIFT_GO_ANALYZER" in r.output


def test_version():
    r = runner.invoke(app, ["version"])
    assert r.exit_code == 0 and r.output.startswith("kyberlift ")
