"""Go functions and methods of another package of the same module, typed from their declarations."""

from __future__ import annotations

from pathlib import Path

from kyberlift.scanner import scan_path


def module(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, int, str]]:
    (tmp_path / "go.mod").write_text("module example.test/m\n\ngo 1.24\n")
    for rel, src in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(src)
    result = scan_path(tmp_path)
    return sorted(
        (f.file_path, f.start_line, f.source_evidence.rule_id)
        for f in result.findings
        if f.source_evidence.rule_id != "go-import-only"
    )


APP = """package app

import (
	"crypto"

	"example.test/m/keys"
)

func Sign(d []byte) {
	keys.Load().Sign(nil, d, crypto.SHA256)
	s := keys.Store{}
	s.Signing().Sign(nil, d, crypto.SHA256)
}
"""


def test_results_declared_in_another_package_type_the_call(tmp_path):
    found = module(tmp_path, {
        "keys/keys.go": "package keys\n\nimport \"crypto/rsa\"\n\n"
        "func Load() *rsa.PrivateKey { return nil }\n\n"
        "type Store struct{}\n\nfunc (Store) Signing() *rsa.PrivateKey { return nil }\n",
        "app/app.go": APP,
    })  # fmt: skip
    assert found == [("app/app.go", 10, "go-rsa-sign"), ("app/app.go", 12, "go-rsa-sign")]


def test_results_of_another_type_in_another_package_are_not_reported(tmp_path):
    found = module(tmp_path, {
        "keys/keys.go": "package keys\n\ntype Signer struct{}\n\nfunc (Signer) Sign(a, b, c any) {}\n\n"
        "func Load() Signer { return Signer{} }\n\n"
        "type Store struct{}\n\nfunc (Store) Signing() Signer { return Signer{} }\n",
        "app/app.go": APP,
    })  # fmt: skip
    assert found == []
