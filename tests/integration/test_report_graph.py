import json

from kyberlift.cli.main import app
from kyberlift.crypto_graph import build_graph
from kyberlift.scanner import scan_path
from typer.testing import CliRunner

from ..conftest import EXAMPLES

runner = CliRunner()


def test_graph_structure_and_certainty():
    result = scan_path(EXAMPLES / "classical-ecdh")
    g = build_graph(result)
    ids = {n.id for n in g.nodes}
    assert all(e.source in ids and e.target in ids for e in g.edges)
    types = {n.type.value for n in g.nodes}
    assert types == {"repository", "source_file", "operation", "algorithm", "library"}
    assert sum(n.type.value == "operation" for n in g.nodes) == len(result.findings)
    uses = {(e.target, e.certainty.value) for e in g.edges if e.type.value == "USES"}
    assert uses == {("alg:ECDH (P-256)", "CONFIRMED"), ("alg:ECDH", "INFERRED")}
    assert not any(e.type.value == "COMMUNICATES_WITH" for e in g.edges)
    assert any("peers cannot be determined" in n for n in g.notes)


def test_import_only_is_a_dependency_not_an_operation():
    g = build_graph(scan_path(EXAMPLES / "import-only"))
    assert not any(n.type.value in {"operation", "algorithm"} for n in g.nodes)
    assert [(e.type.value, e.target) for e in g.edges if e.source.startswith("file:")] == [
        ("DEPENDS_ON", "lib:crypto/rsa")
    ]


def test_empty_repository_graph_and_report():
    g = build_graph(scan_path(EXAMPLES / "empty-repo"))
    assert [n.type.value for n in g.nodes] == ["repository"] and g.edges == []
    r = runner.invoke(app, ["report", str(EXAMPLES / "empty-repo")])
    assert r.exit_code == 0 and "Summary (0 findings)" in r.output


def test_cli_report_markdown_without_context():
    r = runner.invoke(app, ["report", str(EXAMPLES / "classical-tls")])
    assert r.exit_code == 0
    assert "**none provided**" in r.output and "planned recipe `go-tls-pq-readiness`" in r.output
    assert "**Automated change:** not available" in r.output and "does not prove the absence" in r.output


def test_cli_report_context_changes_levels(tmp_path):
    base = ["report", str(EXAMPLES / "classical-ecdh"), "--format", "json"]
    none = json.loads(runner.invoke(app, base).stdout)
    crit = json.loads(
        runner.invoke(app, [*base, "--data-sensitivity", "long_lived_secret", "--exposure", "internet"]).stdout
    )
    assert none["by_risk"] == {"HIGH": 3} and crit["by_risk"] == {"CRITICAL": 3}
    ctx = tmp_path / "ctx.json"
    ctx.write_text('{"data_sensitivity": "public", "exposure": "internet"}')
    low = json.loads(runner.invoke(app, [*base, "--context", str(ctx)]).stdout)
    assert low["by_risk"] == {"LOW": 3} and low["context"]["data_sensitivity"] == "public"
    overridden = json.loads(runner.invoke(app, [*base, "--context", str(ctx), "--data-sensitivity", "internal"]).stdout)
    assert overridden["by_risk"] == {"HIGH": 3}


def test_cli_report_and_graph_from_findings_and_errors(tmp_path):
    findings = tmp_path / "f.json"
    runner.invoke(app, ["scan", str(EXAMPLES / "classical-tls"), "--format", "json", "--output", str(findings)])
    out = tmp_path / "report.md"
    r = runner.invoke(app, ["report", "--from-findings", str(findings), "--output", str(out)])
    assert r.exit_code == 0 and out.read_text().startswith("# Kyberlift migration report")
    g = runner.invoke(app, ["graph", "--from-findings", str(findings)])
    assert g.exit_code == 0 and len(json.loads(g.stdout)["nodes"]) > 3

    bad = tmp_path / "bad.json"
    bad.write_text('{"data_sensitivity": "top-secret"}')
    r = runner.invoke(app, ["report", str(EXAMPLES / "classical-tls"), "--context", str(bad)])
    assert r.exit_code == 2 and "data_sensitivity" in r.output
    bad.write_text('{"unknown_field": 1}')
    assert runner.invoke(app, ["report", str(EXAMPLES / "classical-tls"), "--context", str(bad)]).exit_code == 2
    bad.write_text("not json")
    assert runner.invoke(app, ["report", str(EXAMPLES / "classical-tls"), "--context", str(bad)]).exit_code == 2
    assert runner.invoke(app, ["report", str(EXAMPLES), "--exposure", "moon"]).exit_code == 2
    assert runner.invoke(app, ["graph"]).exit_code == 2
    assert runner.invoke(app, ["report", str(tmp_path / "nope")]).exit_code == 2
