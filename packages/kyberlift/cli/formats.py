"""Scan outputs for CI: SARIF for code scanning, a Markdown summary for job pages, and the
selections a CI gate needs (test code left out, findings new since a baseline scan)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from kyberlift import __version__
from kyberlift.schema import Finding, QuantumRelevance, RiskLevel, ScanResult

INFO_URI = "https://github.com/narendarreddyk7-beep/kyberlift"

# Most severe first. UNKNOWN sits between MEDIUM and LOW: it is a finding that needs a person to look.
RISK_ORDER = [
    RiskLevel.CRITICAL,
    RiskLevel.HIGH,
    RiskLevel.MEDIUM,
    RiskLevel.UNKNOWN,
    RiskLevel.LOW,
    RiskLevel.INFORMATIONAL,
]

# SARIF result levels. Code scanning shows error and warning prominently and note quietly.
_SARIF_LEVEL = {
    RiskLevel.CRITICAL: "error",
    RiskLevel.HIGH: "error",
    RiskLevel.MEDIUM: "warning",
    RiskLevel.UNKNOWN: "warning",
    RiskLevel.LOW: "note",
    RiskLevel.INFORMATIONAL: "note",
}


IMPORT_ONLY_RULES = frozenset({"go-import-only", "py-import-only", "java-import-only"})


def is_import_only(f: Finding) -> bool:
    """A file imports a crypto library and nothing it does with it was recognised."""
    return f.source_evidence.rule_id in IMPORT_ONLY_RULES


def group_imports(findings: list[Finding]) -> list[tuple[str, list[str]]]:
    """Import-only findings as (library, sorted files), most files first."""
    by_library: dict[str, set[str]] = {}
    for f in findings:
        by_library.setdefault(f.library or "unknown library", set()).add(f.file_path)
    return sorted(((lib, sorted(files)) for lib, files in by_library.items()), key=lambda x: (-len(x[1]), x[0]))


def at_or_above(level: RiskLevel) -> set[RiskLevel]:
    """The risk levels a gate set at ``level`` fails on."""
    return set(RISK_ORDER[: RISK_ORDER.index(level) + 1])


def _restated(result: ScanResult, findings: list[Finding]) -> ScanResult:
    by_risk = Counter(f.risk_level.value for f in findings)
    by_purpose = Counter(f.cryptographic_purpose.value for f in findings)
    stats = result.stats.model_copy(
        update={
            "findings_total": len(findings),
            "findings_by_risk": {r.value: by_risk[r.value] for r in RISK_ORDER if by_risk[r.value]},
            "findings_by_purpose": dict(sorted(by_purpose.items())),
        }
    )
    return result.model_copy(update={"findings": findings, "stats": stats})


def without_test_code(result: ScanResult) -> ScanResult:
    return _restated(result, [f for f in result.findings if not f.source_evidence.in_test_file])


class BaselineError(ValueError):
    """The baseline file is missing or is not a Kyberlift JSON scan result."""


def load_baseline(path: Path) -> set[str]:
    """Fingerprints of a previous ``kyberlift scan -f json`` result."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(f"Baseline file not found: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"Baseline file is not readable JSON: {path}") from exc
    if not isinstance(data, dict) or data.get("tool") != "kyberlift" or not isinstance(data.get("findings"), list):
        raise BaselineError(f"Baseline file is not a Kyberlift JSON scan result: {path}")
    return {f["fingerprint"] for f in data["findings"] if isinstance(f, dict) and "fingerprint" in f}


def new_since(result: ScanResult, baseline: set[str]) -> ScanResult:
    """Only the findings whose fingerprint the baseline does not have.

    Fingerprints ignore line numbers, so moving code does not make a finding new; changing the
    statement, or moving it to another file, does.
    """
    return _restated(result, [f for f in result.findings if f.fingerprint not in baseline])


def _message(f: Finding) -> str:
    return (
        f"{f.algorithm} ({f.cryptographic_purpose.value.replace('_', ' ').lower()}), "
        f"risk {f.risk_level.value}. {f.explanation} Next step: {f.recommended_next_step}"
    )


_RELEVANCE_SUFFIX = {
    QuantumRelevance.QUANTUM_VULNERABLE: "quantum-vulnerable",
    QuantumRelevance.HYBRID_POST_QUANTUM: "hybrid post-quantum",
    QuantumRelevance.POST_QUANTUM: "post-quantum",
    QuantumRelevance.CONTEXT_DEPENDENT: "depends on runtime",
    QuantumRelevance.NOT_DETERMINED: "review needed",
}


def _rule_title(f: Finding) -> str:
    """What code scanning shows as the alert title: the rule's own one-line explanation."""
    text = f.explanation.strip().rstrip(".")
    suffix = _RELEVANCE_SUFFIX.get(f.quantum_relevance)
    return f"{text} ({suffix})" if suffix else text


def to_sarif(result: ScanResult, *, include_informational: bool = False, uri_prefix: str = "") -> dict[str, Any]:
    """SARIF 2.1.0, as GitHub code scanning reads it.

    Each finding's fingerprint goes in partialFingerprints, so code scanning tracks it across
    commits and marks the ones a pull request introduces. Informational findings (a file that
    imports a crypto library and nothing more) are left out unless asked for. ``uri_prefix`` is the
    scanned directory's path inside the repository, since code scanning wants repository paths.
    """
    findings = [f for f in result.findings if include_informational or f.risk_level is not RiskLevel.INFORMATIONAL]
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rule_id = f.source_evidence.rule_id
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": _rule_title(f)},
                "fullDescription": {"text": f.risk_rationale},
                "help": {"text": f.recommended_next_step},
                "helpUri": f"{INFO_URI}/blob/main/docs/user-guide.md",
                "properties": {"tags": ["security", "cryptography", "post-quantum"]},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[f.risk_level],
                "message": {"text": _message(f)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri_prefix + f.file_path, "uriBaseId": "%SRCROOT%"},
                            "region": {
                                "startLine": f.start_line,
                                "endLine": f.end_line,
                                "startColumn": max(1, f.source_evidence.start_column),
                            },
                        }
                    }
                ],
                "partialFingerprints": {"kyberliftFingerprint/v1": f.fingerprint},
                "properties": {
                    "riskLevel": f.risk_level.value,
                    "confidence": f.confidence.value,
                    "quantumRelevance": f.quantum_relevance.value,
                    "algorithm": f.algorithm,
                    "inTestFile": f.source_evidence.in_test_file,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Kyberlift",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": "kyberlift/"},
                "results": results,
            }
        ],
    }


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_summary(result: ScanResult, *, title: str = "Kyberlift scan", link_base: str | None = None,
                   limit: int = 50) -> str:  # fmt: skip
    """A short Markdown report for a CI job page or a pull request comment."""
    s = result.stats
    counts = ", ".join(f"{v} {k}" for k, v in s.findings_by_risk.items()) or "none"
    out = [f"### {title}", "", f"**{s.findings_total}** finding(s): {counts}. {s.files_scanned} files scanned.", ""]
    ordered = sorted(
        (f for f in result.findings if f.risk_level is not RiskLevel.INFORMATIONAL),
        key=lambda f: (RISK_ORDER.index(f.risk_level), f.file_path, f.start_line),
    )
    if not result.findings:
        out.append("No findings to report." if "new" not in title.lower() else "Nothing new since the base.")
    if ordered:
        out += ["| Risk | Algorithm | Where | Next step |", "| --- | --- | --- | --- |"]
        for f in ordered[:limit]:
            where = f"{f.file_path}:{f.start_line}"
            if link_base:
                where = f"[{where}]({link_base.rstrip('/')}/{f.file_path}#L{f.start_line})"
            else:
                where = f"`{where}`"
            out.append(f"| {f.risk_level.value} | {_cell(f.algorithm)} | {where} | {_cell(f.recommended_next_step)} |")
        if len(ordered) > limit:
            out.append(f"\n{len(ordered) - limit} more not shown; the full list is in the scan artifacts.")
    imports = [f for f in result.findings if is_import_only(f)]
    if imports:
        libs = ", ".join(f"{lib} ({len(files)})" for lib, files in group_imports(imports)[:5])
        out.append(f"\n{len(imports)} file(s) import a crypto library with no use found, not listed: {libs}.")
    if s.truncated:
        out.append("\n**Warning:** the file limit was reached, so this scan is incomplete.")
    out += ["", f"<sub>Kyberlift {__version__}. {result.coverage_notice}</sub>", ""]
    return "\n".join(out)
