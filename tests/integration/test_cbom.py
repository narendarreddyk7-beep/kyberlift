"""CBOM export: every document must pass the official CycloneDX 1.7 JSON Schema."""

import copy
import json
from datetime import UTC, datetime

import pytest
from kyberlift.cbom import build_inventory, to_cyclonedx, validate_cbom, validation_errors
from kyberlift.cbom.inventory import AssetKind
from kyberlift.cli.main import app
from kyberlift.scanner import scan_path
from typer.testing import CliRunner

from ..conftest import EXAMPLES

runner = CliRunner()
FIXTURES = sorted(p.name for p in EXAMPLES.iterdir() if p.is_dir())


def bom_for(name: str) -> dict:
    return to_cyclonedx(build_inventory(scan_path(EXAMPLES / name)))


@pytest.mark.parametrize("fixture", [*FIXTURES, "."])
def test_every_fixture_exports_a_schema_valid_cbom(fixture):
    bom = bom_for(fixture)
    assert validation_errors(bom) == []
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.7"


def test_validator_really_rejects_nonconforming_documents():
    good = bom_for("classical-rsa-signature")
    validate_cbom(good)

    def broken(mutate):
        bad = copy.deepcopy(good)
        mutate(bad)
        return validation_errors(bad)

    assert broken(lambda b: b.update(serialNumber="not-a-urn"))
    assert broken(lambda b: b["components"][0].update(madeUpField=1))
    assert broken(lambda b: b["components"][0]["cryptoProperties"].update(assetType="quantum-thing"))
    alg = lambda b: b["components"][0]["cryptoProperties"]["algorithmProperties"]  # noqa: E731
    assert broken(lambda b: alg(b).update(primitive="signing"))
    assert broken(lambda b: alg(b).update(algorithmFamily="RSA-ish"))  # enum lives in cryptography-defs schema
    assert broken(lambda b: alg(b).update(nistQuantumSecurityLevel=9))
    assert broken(lambda b: b["components"].append(copy.deepcopy(b["components"][0])))  # duplicate bom-ref
    assert broken(lambda b: b["dependencies"].append({"ref": "nope"}))


def test_classical_tls_inventory_links_protocol_to_groups():
    inv = build_inventory(scan_path(EXAMPLES / "classical-tls"))
    by_ref = {a.ref: a for a in inv.assets}
    protocols = [a for a in inv.assets if a.kind is AssetKind.PROTOCOL]
    assert len(protocols) == 2
    server = next(p for p in protocols if p.occurrences[0].file_path == "server.go")
    client = next(p for p in protocols if p.occurrences[0].file_path == "client.go")
    assert [by_ref[r].name for r in server.uses] == ["X25519", "ECDH (P-256)"]
    assert [by_ref[r].name for r in client.uses] == ["ECDH (P-256)"]
    assert all(by_ref[r].nist_quantum_security_level == 0 for r in server.uses)
    (default,) = [
        a for a in build_inventory(scan_path(EXAMPLES / "tls-defaults")).assets if a.kind is AssetKind.PROTOCOL
    ]
    assert default.protocol_context["groupSelection"] == "default-groups"
    assert default.uses == [] and "effective key exchange groups" in default.unresolved


def test_purpose_drives_primitive_and_family():
    def algs(name):
        return {a.name: a for a in build_inventory(scan_path(EXAMPLES / name)).assets}

    sig = algs("classical-rsa-signature")["RSA-PKCS1v15"]
    assert (sig.primitive, sig.algorithm_family, sig.padding) == ("signature", "RSASSA-PKCS1", "pkcs1v15")
    assert sig.crypto_functions == {"sign", "verify"} and len(sig.occurrences) == 2
    enc = algs("rsa-encryption")["RSA-OAEP"]
    assert (enc.primitive, enc.algorithm_family, enc.padding) == ("pke", "RSAES-OAEP", "oaep")
    kem = algs("mlkem-usage")["ML-KEM-768"]
    assert (kem.primitive, kem.parameter_set, kem.nist_quantum_security_level) == ("kem", "768", 3)
    hybrid = algs("hybrid-pq-tls")["X25519MLKEM768"]
    assert (hybrid.primitive, hybrid.nist_quantum_security_level) == ("combiner", 3)


def test_undeterminable_attributes_are_listed_not_invented():
    assets = {a.name: a for a in build_inventory(scan_path(EXAMPLES / "classical-rsa-signature")).assets}
    keygen = assets["RSA"]
    assert keygen.primitive == "unknown" and keygen.algorithm_family is None
    assert "key size" in keygen.unresolved
    ecdsa = next(
        a for a in build_inventory(scan_path(EXAMPLES / "classical-ecdsa-signature")).assets if a.name == "ECDSA"
    )
    assert ecdsa.elliptic_curve is None and "curve" in ecdsa.unresolved
    cert = next(
        a for a in build_inventory(scan_path(EXAMPLES / "x509-certificate")).assets if a.kind is AssetKind.CERTIFICATE
    )
    bom = to_cyclonedx(build_inventory(scan_path(EXAMPLES / "x509-certificate")))
    comp = next(c for c in bom["components"] if c["bom-ref"] == cert.ref)
    assert comp["cryptoProperties"] == {"assetType": "certificate"}
    assert "signature algorithm" in cert.unresolved


def test_import_only_and_symmetric_code_produce_no_assets():
    inv = build_inventory(scan_path(EXAMPLES / "import-only"))
    assert inv.assets == [] and inv.excluded_import_only == 1
    bom = to_cyclonedx(inv)
    assert bom["components"] == [] and validation_errors(bom) == []
    assert bom_for("symmetric-only")["components"] == []


def test_occurrences_point_at_real_findings():
    result = scan_path(EXAMPLES / "classical-ecdh")
    bom = to_cyclonedx(build_inventory(result))
    locations = {(o["location"], o["line"]) for c in bom["components"] for o in c["evidence"]["occurrences"]}
    assert locations == {(f.file_path, f.start_line) for f in result.findings}
    ids = {p["value"] for c in bom["components"] for p in c["properties"] if p["name"] == "kyberlift:finding"}
    assert ids == {f.finding_id for f in result.findings}


def test_export_is_deterministic_given_serial_and_timestamp():
    result = scan_path(EXAMPLES / "aliased-imports")
    kw = {
        "serial_number": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "timestamp": datetime(2026, 1, 1, tzinfo=UTC),
    }
    assert to_cyclonedx(build_inventory(result), **kw) == to_cyclonedx(build_inventory(result), **kw)


def test_cli_cbom_to_file_and_from_findings(tmp_path):
    out = tmp_path / "kyberlift.cdx.json"
    r = runner.invoke(app, ["cbom", str(EXAMPLES / "classical-tls"), "--output", str(out)])
    assert r.exit_code == 0 and "schema validation passed" in r.output
    direct = json.loads(out.read_text())
    assert validation_errors(direct) == [] and len(direct["components"]) == 4

    findings = tmp_path / "findings.json"
    runner.invoke(app, ["scan", str(EXAMPLES / "classical-tls"), "--format", "json", "--output", str(findings)])
    r2 = runner.invoke(app, ["cbom", "--from-findings", str(findings)])
    assert r2.exit_code == 0
    converted = json.loads(r2.stdout)
    assert [c["bom-ref"] for c in converted["components"]] == [c["bom-ref"] for c in direct["components"]]


def test_cli_cbom_usage_errors(tmp_path):
    assert runner.invoke(app, ["cbom"]).exit_code == 2
    assert runner.invoke(app, ["cbom", str(tmp_path / "missing")]).exit_code == 2
    junk = tmp_path / "junk.json"
    junk.write_text('{"not": "a scan"}')
    r = runner.invoke(app, ["cbom", "--from-findings", str(junk)])
    assert r.exit_code == 2 and "not a Kyberlift scan result" in r.output
    assert runner.invoke(app, ["cbom", str(tmp_path), "--from-findings", str(junk)]).exit_code == 2
