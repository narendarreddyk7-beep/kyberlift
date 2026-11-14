import pytest
from kyberlift.scanner.policy import ModuleContext, classify, parse_go_version
from kyberlift.schema import CryptographicPurpose, MigrationStatus, QuantumRelevance, RiskLevel

NO_CTX = ModuleContext(go_version=None, mlkem_disabled_by=None)


def ctx(v: str | None, off: str | None = None) -> ModuleContext:
    return ModuleContext(go_version=v, mlkem_disabled_by=off)


@pytest.mark.parametrize(
    ("text", "expected"),
    [("1.24", (1, 24)), ("1.22.3", (1, 22)), ("go1.26.1", (1, 26)), ("1", (1, 0)), ("", None), ("abc", None)],
)
def test_parse_go_version(text, expected):
    assert parse_go_version(text) == expected


def test_not_every_rsa_or_ecc_finding_is_critical_or_even_high():
    levels = {
        r: classify(r, {}, NO_CTX).risk_level
        for r in [
            "go-rsa-keygen",
            "go-rsa-sign",
            "go-rsa-encrypt",
            "go-ecdsa-sign",
            "go-ecdh-curve",
            "go-elliptic-curve",
        ]
    }
    assert RiskLevel.CRITICAL not in levels.values()
    assert levels["go-rsa-sign"] == levels["go-ecdsa-sign"] == RiskLevel.MEDIUM
    assert levels["go-rsa-encrypt"] == levels["go-ecdh-curve"] == RiskLevel.HIGH
    assert levels["go-rsa-keygen"] == levels["go-elliptic-curve"] == RiskLevel.UNKNOWN


def test_signature_findings_never_recommend_a_kem_as_replacement():
    for rule in ["go-rsa-sign", "go-ecdsa-sign", "go-ed25519-sign", "go-ecdsa-keygen"]:
        step = classify(rule, {}, NO_CTX).recommended_next_step
        assert "FIPS 204" in step and "ML-KEM is not a replacement" in step


def test_key_establishment_findings_never_recommend_a_signature_scheme():
    for rule in ["go-ecdh-curve", "go-ecdh-agree", "go-x25519"]:
        step = classify(rule, {}, NO_CTX).recommended_next_step
        assert "FIPS 203" in step and "ML-DSA" not in step and "SLH-DSA" not in step


def test_post_quantum_and_import_only_are_informational():
    for rule in ["go-mlkem", "go-mlkem-method", "go-circl-mldsa", "go-import-only"]:
        c = classify(rule, {}, NO_CTX)
        assert c.risk_level is RiskLevel.INFORMATIONAL
        assert c.migration_status is MigrationStatus.NOT_APPLICABLE
    assert classify("go-import-only", {}, NO_CTX).quantum_relevance is QuantumRelevance.NOT_DETERMINED


@pytest.mark.parametrize(
    ("attrs", "context", "risk", "relevance"),
    [
        ({}, ctx("1.24"), RiskLevel.LOW, QuantumRelevance.HYBRID_POST_QUANTUM),
        ({}, ctx("1.26.2"), RiskLevel.LOW, QuantumRelevance.HYBRID_POST_QUANTUM),
        ({}, ctx("1.23"), RiskLevel.HIGH, QuantumRelevance.QUANTUM_VULNERABLE),
        ({}, ctx(None), RiskLevel.UNKNOWN, QuantumRelevance.CONTEXT_DEPENDENT),
        ({}, ctx("1.24", "a godebug tlsmlkem=0 line in go.mod"), RiskLevel.HIGH, QuantumRelevance.QUANTUM_VULNERABLE),
        (
            {"max_version_below_tls13": True, "max_version": "tls.VersionTLS12"},
            ctx("1.24"),
            RiskLevel.HIGH,
            QuantumRelevance.QUANTUM_VULNERABLE,
        ),
    ],
)
def test_tls_default_groups_depend_on_module_context(attrs, context, risk, relevance):
    c = classify("go-tls-default-groups", attrs, context)
    assert (c.risk_level, c.quantum_relevance) == (risk, relevance)


def test_tls_explicit_groups():
    classical = classify("go-tls-explicit-classical-groups", {"curve_preferences": ["P-256"]}, ctx("1.24"))
    assert classical.risk_level is RiskLevel.HIGH and "P-256" in classical.risk_rationale
    hybrid = classify("go-tls-explicit-pq-groups", {"hybrid_listed": True, "classical_fallback_listed": True}, NO_CTX)
    assert hybrid.risk_level is RiskLevel.INFORMATIONAL
    assert hybrid.quantum_relevance is QuantumRelevance.HYBRID_POST_QUANTUM
    assert "depends on the remote peer" in hybrid.risk_rationale
    assert classify("go-tls-unresolved-groups", {}, NO_CTX).risk_level is RiskLevel.UNKNOWN


def test_unknown_rule_is_unknown_not_guessed():
    c = classify("some-future-rule", {}, NO_CTX)
    assert c.risk_level is RiskLevel.UNKNOWN and c.quantum_relevance is QuantumRelevance.NOT_DETERMINED


def test_no_classification_claims_certification():
    banned = ["quantum-proof", "fips-validated", "nist-certified", "guarantee"]
    for rule in ["go-rsa-sign", "go-mlkem", "go-tls-explicit-pq-groups", "go-tls-default-groups", "go-x509-create"]:
        c = classify(rule, {"hybrid_listed": True}, ctx("1.24"))
        text = " ".join([c.explanation, c.risk_rationale, c.recommended_next_step]).lower()
        assert not any(b in text for b in banned)


def test_purpose_enum_contains_required_categories():
    required = {
        "KEY_ESTABLISHMENT",
        "KEY_ENCAPSULATION",
        "DIGITAL_SIGNATURE",
        "PUBLIC_KEY_ENCRYPTION",
        "CERTIFICATE_USAGE",
        "TLS_CONFIGURATION",
        "POST_QUANTUM_USAGE",
        "UNKNOWN",
    }
    assert required <= {p.value for p in CryptographicPurpose}


def test_ssh_key_exchange_is_rated_from_the_list_it_names():
    ctx = NO_CTX
    classical = classify("go-ssh-kex", {"key_exchanges": ["curve25519-sha256"], "hybrid_listed": False}, ctx)
    assert classical.risk_level is RiskLevel.HIGH and classical.quantum_relevance is QuantumRelevance.QUANTUM_VULNERABLE
    hybrid = classify(
        "go-ssh-kex",
        {
            "key_exchanges": ["mlkem768x25519-sha256", "curve25519-sha256"],
            "hybrid_listed": True,
            "classical_listed": True,
        },
        ctx,
    )
    assert hybrid.risk_level is RiskLevel.INFORMATIONAL
    assert hybrid.quantum_relevance is QuantumRelevance.HYBRID_POST_QUANTUM and "classical" in hybrid.risk_rationale
    unknown = classify("go-ssh-kex", {"key_exchanges_unresolved": True}, ctx)
    assert unknown.risk_level is RiskLevel.UNKNOWN and unknown.quantum_relevance is QuantumRelevance.NOT_DETERMINED


def test_new_rule_families_have_a_policy_and_do_not_overclaim():
    ctx = NO_CTX
    suite = classify("go-tls-cipher-suite", {}, ctx)
    assert suite.risk_level is RiskLevel.HIGH and "TLS 1.3" in suite.recommended_next_step
    assert "only if" in suite.explanation  # a referenced constant is not proof that it is negotiated
    ssh_auth = classify("go-ssh-publickey-auth", {}, ctx)
    assert ssh_auth.risk_level is RiskLevel.MEDIUM and ssh_auth.migration_status is MigrationStatus.NEEDS_CONTEXT
    assert "ML-KEM" not in ssh_auth.recommended_next_step  # a KEM is not a replacement for a signature
    for rule in ("go-nacl-box", "go-nacl-box-keygen"):
        assert classify(rule, {}, ctx).risk_level is RiskLevel.HIGH


def test_every_rule_any_analyzer_can_emit_has_a_policy():
    """A rule without one falls back to 'No classification policy exists', which no user should see."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    sources = [
        *(root / "go" / "analyzer").glob("*.go"),
        root / "packages/kyberlift/scanner/python_analyzer.py",
        root / "packages/kyberlift/scanner/java_analyzer.py",
    ]
    ids = set()
    for src in sources:
        if src.name.endswith("_test.go"):
            continue
        ids |= set(re.findall(r'"((?:go|py|java)-[a-z0-9-]+)"', src.read_text()))
    ids -= {"go-version"}  # not a rule id
    assert len(ids) > 60
    missing = sorted(r for r in ids if classify(r, {}, NO_CTX).risk_rationale.startswith("No classification policy"))
    assert missing == []
