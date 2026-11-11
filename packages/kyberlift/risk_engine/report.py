"""Migration report built from a scan result and its assessments."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable

from pydantic import BaseModel

from kyberlift.risk_engine.context import RiskContext
from kyberlift.risk_engine.engine import Assessment, Category, assess_all
from kyberlift.schema import Finding, RiskLevel, ScanResult

_ORDER = [
    RiskLevel.CRITICAL,
    RiskLevel.HIGH,
    RiskLevel.MEDIUM,
    RiskLevel.UNKNOWN,
    RiskLevel.LOW,
    RiskLevel.INFORMATIONAL,
]


class ReportItem(BaseModel):
    finding: Finding
    assessment: Assessment


class MigrationReport(BaseModel):
    scan_id: str
    repository_id: str
    root: str
    context: RiskContext
    context_provided: bool
    total_findings: int
    by_category: dict[str, int]
    by_purpose: dict[str, int]
    by_risk: dict[str, int]
    post_quantum_usage: list[str]  # finding ids
    migration_candidates: list[str]  # a deterministic recipe is planned or available
    manual_review: list[str]  # quantum-vulnerable, no recipe
    needs_context: list[str]  # undetermined usage
    unconfirmed: list[str]  # import-only notes
    unsupported_scenarios: list[str]
    items: list[ReportItem]
    coverage_notice: str


def build_report(result: ScanResult, ctx: RiskContext | None = None) -> MigrationReport:
    ctx = ctx or RiskContext()
    assessments = assess_all(result.findings, ctx)
    items = sorted(
        (ReportItem(finding=f, assessment=a) for f, a in zip(result.findings, assessments, strict=True)),
        key=lambda i: (_ORDER.index(i.assessment.risk_level), i.finding.file_path, i.finding.start_line),
    )

    def ids(pred: Callable[[Assessment], bool]) -> list[str]:
        return [i.finding.finding_id for i in items if pred(i.assessment)]

    vulnerable = {Category.CONFIDENTIALITY, Category.AUTHENTICITY}
    unsupported = [f"{p.file_path}: not fully analysed ({p.message})" for p in result.parse_errors]
    unsupported += [f"{s.path}: skipped ({s.reason})" for s in result.skipped_files]
    if result.stats.truncated:
        unsupported.append("File limit reached: the scan is incomplete.")
    low_conf = [i for i in items if i.finding.source_evidence.detection_kind.value == "HEURISTIC_METHOD_CALL"]
    if low_conf:
        unsupported.append(f"{len(low_conf)} finding(s) matched by method name only (receiver type not resolved).")
    return MigrationReport(
        scan_id=result.scan_id,
        repository_id=result.repository_id,
        root=result.root,
        context=ctx,
        context_provided=ctx.provided,
        total_findings=len(items),
        by_category=dict(sorted(Counter(i.assessment.category.value for i in items).items())),
        by_purpose=dict(sorted(Counter(i.finding.cryptographic_purpose.value for i in items).items())),
        by_risk={lvl.value: n for lvl in _ORDER if (n := sum(i.assessment.risk_level is lvl for i in items))},
        post_quantum_usage=ids(lambda a: a.category is Category.POST_QUANTUM),
        migration_candidates=ids(lambda a: a.automation.recipe_id is not None),
        manual_review=ids(lambda a: a.category in vulnerable and a.automation.recipe_id is None),
        needs_context=ids(lambda a: a.category is Category.UNDETERMINED),
        unconfirmed=ids(lambda a: a.category is Category.UNCONFIRMED),
        unsupported_scenarios=unsupported,
        items=items,
        coverage_notice=result.coverage_notice,
    )


def render_markdown(r: MigrationReport) -> str:
    by_id = {i.finding.finding_id: i for i in r.items}

    def table(d: dict[str, int]) -> list[str]:
        return ["| | Count |", "|---|---|", *[f"| {k} | {v} |" for k, v in d.items()], ""]

    def listing(title: str, id_list: list[str], empty: str) -> list[str]:
        out = [f"## {title} ({len(id_list)})", ""]
        if not id_list:
            return [*out, empty, ""]
        for fid in id_list:
            f, a = by_id[fid].finding, by_id[fid].assessment
            recipe = f" — planned recipe `{a.automation.recipe_id}`" if a.automation.recipe_id else ""
            out.append(f"- `{fid}` [{a.risk_level.value}] {f.algorithm} — `{f.file_path}:{f.start_line}`{recipe}")
        return [*out, ""]

    c = r.context
    out = [
        "# Kyberlift migration report",
        "",
        f"Repository `{r.repository_id}` at `{r.root}` — scan `{r.scan_id}`",
        "",
        "Context: "
        + (
            f"data sensitivity **{c.data_sensitivity.value}**, exposure **{c.exposure.value}**, long-lived signatures "
            f"**{'not stated' if c.long_lived_signatures is None else c.long_lived_signatures}**."
            if r.context_provided
            else "**none provided** — levels are baselines; confidentiality findings need sensitivity and exposure."
        ),
        "",
        f"## Summary ({r.total_findings} findings)",
        "",
        "### By risk level",
        "",
        *table(r.by_risk),
        "### By category",
        "",
        *table(r.by_category),
        "### By cryptographic purpose",
        "",
        *table(r.by_purpose),
        *listing("Migration candidates", r.migration_candidates, "None. No finding matches a planned recipe."),
        *listing("Manual / expert review", r.manual_review, "None."),
        *listing("Needs context", r.needs_context, "None."),
        *listing("Known post-quantum usage", r.post_quantum_usage, "None detected."),
        *listing("Unconfirmed (import only)", r.unconfirmed, "None."),
        f"## Unsupported scenarios ({len(r.unsupported_scenarios)})",
        "",
        *([f"- {u}" for u in r.unsupported_scenarios] or ["None recorded for this scan."]),
        "",
        "## Findings",
        "",
    ]
    for i in r.items:
        f, a = i.finding, i.assessment
        out += [
            f"### [{a.risk_level.value}] {f.algorithm} — `{f.file_path}:{f.start_line}`",
            "",
            f"`{f.finding_id}` · {a.category.value} · status {a.migration_status.value}"
            + (f" · baseline {a.baseline_risk_level.value}" if a.baseline_risk_level is not a.risk_level else ""),
            "",
            f"1. **Found:** {a.what_was_found}",
            f"2. **Used for:** {a.purpose}",
            f"3. **Why quantum computing matters:** {a.why_quantum_matters}",
            f"4. **Context needed:** {a.context_needed}",
            f"5. **Standards / approach:** {'; '.join(a.relevant_standards) or 'n/a'}. {a.migration_approach}",
            f"6. **Automated change:** {'available' if a.automation.supported else 'not available'}. "
            + a.automation.note,
            "",
            "Facts: " + " ".join(a.facts),
            "",
            *(["Assumptions: " + " ".join(a.assumptions), ""] if a.assumptions else []),
        ]
    out += [f"_{r.coverage_notice}_", ""]
    return "\n".join(out)
