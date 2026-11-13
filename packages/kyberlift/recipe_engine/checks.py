"""Precondition checkers. One function per recipe, evaluated against scan facts only.

A check returns UNKNOWN (never SATISFIED) when the scan does not contain the
fact it needs.
"""

from __future__ import annotations

from collections.abc import Callable

from kyberlift.recipe_engine.models import CheckStatus, PreconditionResult, Recipe
from kyberlift.scanner.policy import parse_go_version
from kyberlift.scanner.service import _module_context, _module_for
from kyberlift.schema import Confidence, Finding, QuantumRelevance, ScanResult

S, N, U = CheckStatus.SATISFIED, CheckStatus.NOT_SATISFIED, CheckStatus.UNKNOWN
Outcome = tuple[CheckStatus, str]


def _tls13(f: Finding) -> Outcome:
    """Hybrid groups are only negotiated in TLS 1.3, so a lower MaxVersion makes the change pointless."""
    attrs = f.source_evidence.attributes
    if attrs.get("max_version_below_tls13"):
        return N, f"MaxVersion is {attrs.get('max_version')}; hybrid groups need TLS 1.3."
    if attrs.get("max_version_unresolved"):
        return U, "MaxVersion is set from an expression that was not evaluated."
    if attrs.get("max_version_resolved"):
        if "max_version" in attrs:
            return S, f"MaxVersion is {attrs['max_version']}."
        where = (
            f"the tls.Config literal at line {attrs['receiver_literal_line']}"
            if attrs.get("receiver") == "literal"
            else "this literal"
        )
        return S, (
            f"MaxVersion is not set in {where} or through its variable in this file "
            "(Go's default maximum allows TLS 1.3). Changes made through aliases or other files are not tracked."
        )
    if attrs.get("receiver") == "declared-type":
        return U, "The tls.Config that receives this assignment is created elsewhere; its MaxVersion is not known."
    if f.source_evidence.evidence_type == "AST_ASSIGNMENT":
        return U, "The value that receives this assignment was not resolved to a tls.Config literal."
    return U, "This scan result does not record MaxVersion tracking; scan again with the current version."


def _hybrid_enabled(f: Finding, scan: ScanResult) -> Outcome:
    ctx = _module_context(f.file_path, scan.modules, scan.debug_directives)
    if ctx.mlkem_disabled_by:
        return N, f"The hybrid group is disabled by {ctx.mlkem_disabled_by}; find out why before changing it."
    return S, "No tlsmlkem=0 setting found in go.mod or //go:debug directives of this module."


def _check_tls(f: Finding, scan: ScanResult) -> dict[str, Outcome]:
    ev = f.source_evidence
    out: dict[str, Outcome] = {}
    if ev.attributes.get("partial_parse"):
        out["explicit-classical-literal"] = (N, "The file has syntax errors and was only partially parsed.")
    elif ev.evidence_type == "AST_RETURN_VALUE":
        out["explicit-classical-literal"] = (
            N,
            "The list is returned from a function, not written in a tls.Config; this recipe does not edit it.",
        )
    elif f.confidence is not Confidence.HIGH:
        out["explicit-classical-literal"] = (
            U,
            "The receiver of the CurvePreferences assignment is not confirmed to be a tls.Config.",
        )
    else:
        groups = ", ".join(ev.attributes.get("curve_preferences", []))
        out["explicit-classical-literal"] = (S, f"Literal list of classical groups: {groups}.")
    mod = _module_for(f.file_path, scan.modules)
    version = parse_go_version(mod.go_version) if mod and mod.go_version else None
    if mod is None or version is None:
        out["go-line-supports-hybrid"] = (U, "No go.mod with a go directive was found for this file.")
    elif version < (1, 24):
        out["go-line-supports-hybrid"] = (
            N,
            f"{mod.go_mod_path} declares go {mod.go_version}; tls.X25519MLKEM768 does not exist before Go 1.24. "
            "Raise the go line first (recipe go-toolchain-pq-readiness covers default-group configurations; "
            "for this module the go line change needs the same review).",
        )
    else:
        out["go-line-supports-hybrid"] = (S, f"{mod.go_mod_path} declares go {mod.go_version}.")
    out["tls13-allowed"] = _tls13(f)
    out["hybrid-not-disabled"] = _hybrid_enabled(f, scan)
    out["not-test-code"] = (N, "The finding is in a _test.go file.") if ev.in_test_file else (S, "Not a test file.")
    return out


def _check_toolchain(f: Finding, scan: ScanResult) -> dict[str, Outcome]:
    out: dict[str, Outcome] = {}
    mod = _module_for(f.file_path, scan.modules)
    version = parse_go_version(mod.go_version) if mod and mod.go_version else None
    if mod is None or version is None:
        out["go-mod-found"] = (U, "No go.mod with a go directive was found for this file.")
        out["default-groups-classical-by-go-line"] = (U, "Cannot be decided without the go.mod go line.")
    else:
        out["go-mod-found"] = (S, f"{mod.go_mod_path} declares go {mod.go_version}.")
        if version >= (1, 24):
            out["default-groups-classical-by-go-line"] = (
                N,
                f"go {mod.go_version} already enables the default hybrid group; no go line change is needed.",
            )
        elif f.quantum_relevance is QuantumRelevance.QUANTUM_VULNERABLE:
            out["default-groups-classical-by-go-line"] = (
                S,
                f"Default groups with go {mod.go_version} (< 1.24): the hybrid group is off by default.",
            )
        else:
            out["default-groups-classical-by-go-line"] = (U, "The finding is not rated quantum-vulnerable.")
    out["tls13-allowed"] = _tls13(f)
    out["hybrid-not-disabled"] = _hybrid_enabled(f, scan)
    tc = parse_go_version(mod.toolchain) if mod and mod.toolchain else None
    if mod is not None and mod.toolchain and (tc is None or tc < (1, 24)):
        out["no-conflicting-toolchain-line"] = (
            N,
            f"go.mod has 'toolchain {mod.toolchain}', older than go1.24; it must be updated too.",
        )
    else:
        out["no-conflicting-toolchain-line"] = (S, "No toolchain line older than go1.24.")
    return out


_CHECKERS: dict[str, Callable[[Finding, ScanResult], dict[str, Outcome]]] = {
    "go-tls-pq-readiness": _check_tls,
    "go-toolchain-pq-readiness": _check_toolchain,
}


def check_preconditions(recipe: Recipe, f: Finding, scan: ScanResult) -> list[PreconditionResult]:
    outcomes = _CHECKERS[recipe.recipe_id](f, scan)
    results = []
    for spec in recipe.preconditions:
        # A documented precondition without an implemented check is UNKNOWN, never assumed true.
        status, detail = outcomes.get(spec.id, (U, "No check is implemented for this precondition."))
        results.append(PreconditionResult(id=spec.id, description=spec.description, status=status, detail=detail))
    return results


def has_checker(recipe_id: str) -> bool:
    return recipe_id in _CHECKERS
