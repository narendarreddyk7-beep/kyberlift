import itertools

import pytest
from kyberlift.risk_engine import DataSensitivity, Exposure, RiskContext, assess, assess_all, build_report
from kyberlift.risk_engine.engine import Category
from kyberlift.scanner import scan_path
from kyberlift.schema import MigrationStatus, RiskLevel

from ..conftest import EXAMPLES

S, E, R = DataSensitivity, Exposure, RiskLevel


def findings(name: str, rule: str | None = None):
    fs = scan_path(EXAMPLES / name).findings
    return [f for f in fs if rule is None or f.source_evidence.rule_id == rule]


ECDH = findings("classical-ecdh", "go-ecdh-curve")[0]
RSA_SIGN = findings("classical-rsa-signature", "go-rsa-sign")[0]
RSA_KEYGEN = findings("classical-rsa-signature", "go-rsa-keygen")[0]


@pytest.mark.parametrize(
    ("sens", "expo", "expected"),
    [
        (S.LONG_LIVED_SECRET, E.INTERNET, R.CRITICAL),
        (S.LONG_LIVED_SECRET, E.INTERNAL, R.HIGH),
        (S.LONG_LIVED_SECRET, E.LOCAL, R.HIGH),
        (S.CONFIDENTIAL, E.INTERNET, R.HIGH),
        (S.CONFIDENTIAL, E.INTERNAL, R.HIGH),
        (S.CONFIDENTIAL, E.LOCAL, R.MEDIUM),
        (S.INTERNAL, E.INTERNET, R.HIGH),
        (S.INTERNAL, E.INTERNAL, R.MEDIUM),
        (S.INTERNAL, E.LOCAL, R.LOW),
        (S.PUBLIC, E.INTERNET, R.LOW),
        (S.PUBLIC, E.LOCAL, R.LOW),
    ],
)
def test_confidentiality_matrix(sens, expo, expected):
    a = assess(ECDH, RiskContext(data_sensitivity=sens, exposure=expo))
    assert a.category is Category.CONFIDENTIALITY and a.risk_level is expected
    assert a.migration_status is MigrationStatus.CLASSIFIED and a.missing_context == []


def test_no_context_keeps_baseline_and_says_what_is_missing():
    a = assess(ECDH)
    assert a.risk_level is R.HIGH is a.baseline_risk_level
    assert a.migration_status is MigrationStatus.NEEDS_CONTEXT
    assert any("data sensitivity" in m for m in a.missing_context)


def test_unknown_exposure_is_an_explicit_assumption():
    a = assess(ECDH, RiskContext(data_sensitivity=S.LONG_LIVED_SECRET))
    assert a.risk_level is R.CRITICAL
    assert "Exposure is unknown; assessed as internet-exposed." in a.assumptions
    assert any("exposure" in m for m in a.missing_context)


def test_signatures_are_never_critical_and_not_harvest_now_decrypt_later():
    for sens, expo, long_lived in itertools.product(S, E, [None, True, False]):
        a = assess(RSA_SIGN, RiskContext(data_sensitivity=sens, exposure=expo, long_lived_signatures=long_lived))
        assert a.category is Category.AUTHENTICITY and a.risk_level is not R.CRITICAL
        assert "decrypted once one exists" not in a.why_quantum_matters
        assert any("FIPS 204" in s for s in a.relevant_standards)
        assert not any("FIPS 203" in s for s in a.relevant_standards)
    assert assess(RSA_SIGN, RiskContext(long_lived_signatures=True)).risk_level is R.HIGH
    assert assess(RSA_SIGN, RiskContext(exposure=E.INTERNAL)).risk_level is R.LOW
    assert assess(RSA_SIGN).risk_level is R.MEDIUM


def test_key_establishment_references_kem_standard_only():
    a = assess(ECDH)
    assert [s.split(",")[0] for s in a.relevant_standards] == ["NIST FIPS 203 (ML-KEM)"]


def test_undetermined_usage_stays_unknown_whatever_the_context():
    for ctx in [RiskContext(), RiskContext(data_sensitivity=S.LONG_LIVED_SECRET, exposure=E.INTERNET)]:
        a = assess(RSA_KEYGEN, ctx)
        assert a.category is Category.UNDETERMINED and a.risk_level is R.UNKNOWN
        assert a.migration_status is MigrationStatus.NEEDS_CONTEXT


def test_post_quantum_and_import_only_are_not_escalated_by_context():
    ctx = RiskContext(data_sensitivity=S.LONG_LIVED_SECRET, exposure=E.INTERNET, long_lived_signatures=True)
    for name in ["mlkem-usage", "hybrid-pq-tls", "import-only", "tls-defaults"]:
        for a in assess_all(findings(name), ctx):
            assert a.risk_level in {R.INFORMATIONAL, R.LOW}
            assert a.category in {Category.POST_QUANTUM, Category.UNCONFIRMED}


def test_test_files_are_capped_at_low(tmp_path):
    (tmp_path / "x_test.go").write_text('package p\nimport "crypto/ecdh"\nfunc f() { ecdh.P256() }\n')
    (f,) = scan_path(tmp_path).findings
    a = assess(f, RiskContext(data_sensitivity=S.LONG_LIVED_SECRET, exposure=E.INTERNET))
    assert a.risk_level is R.LOW and any("_test.go" in x for x in a.facts)


def test_every_assessment_has_the_six_explanation_points_and_honest_automation():
    for d in sorted(p for p in EXAMPLES.iterdir() if p.is_dir()):
        for a in assess_all(scan_path(d).findings):
            assert all([a.what_was_found, a.purpose, a.why_quantum_matters, a.context_needed, a.migration_approach])
            assert a.automation.note and a.facts
            assert a.automation.supported is False  # no recipe is implemented yet


def test_planned_recipes_are_matched_to_the_right_findings():
    def recipe(name):
        return [assess(f).automation.recipe_id for f in findings(name)]

    assert recipe("legacy-toolchain-tls") == ["go-toolchain-pq-readiness"]
    assert recipe("tls-max-version-12") == [None]
    assert recipe("classical-ecdh") == [None, None, None]
    assert recipe("classical-tls") == ["go-tls-pq-readiness", "go-tls-pq-readiness"]
    assert recipe("tls-defaults") == [None]


def test_report_partitions_findings():
    result = scan_path(EXAMPLES)
    r = build_report(result)
    groups = [r.migration_candidates, r.manual_review, r.needs_context, r.post_quantum_usage, r.unconfirmed]
    all_ids = [i for g in groups for i in g]
    assert len(all_ids) == len(set(all_ids)) == r.total_findings == len(result.findings)
    assert sum(r.by_risk.values()) == sum(r.by_category.values()) == sum(r.by_purpose.values()) == r.total_findings
    assert "CRITICAL" not in r.by_risk and not r.context_provided
    assert len(r.unsupported_scenarios) >= 3  # two parse errors + heuristic matches
