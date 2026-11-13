"""Plan generator. A plan is a document: creating one never touches the repository."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from datetime import UTC, datetime

from pydantic import BaseModel

from kyberlift import __version__
from kyberlift.recipe_engine import CheckStatus, PreconditionResult, Recipe, check_preconditions, load_recipes
from kyberlift.risk_engine import RiskContext, assess
from kyberlift.risk_engine.engine import Category
from kyberlift.scanner.service import _module_for
from kyberlift.schema import Finding, MigrationStatus, RiskLevel, ScanResult

APPROVAL_NOTICE = (
    "This plan changes nothing. Generating a patch requires explicit approval of this plan, and applying a "
    "patch to the repository requires a second, separate approval. Kyberlift never merges changes."
)


class PlanItem(BaseModel):
    finding_id: str
    file_path: str
    start_line: int
    algorithm: str
    risk_level: RiskLevel
    recipe_id: str
    recipe_version: str
    recipe_name: str
    state: MigrationStatus
    why: str
    recommended_change: str
    affected_files: list[str]
    preconditions: list[PreconditionResult]
    blocking_reasons: list[str]
    tests_required: list[str]
    dependencies_on_other_systems: list[str]
    expected_security_property: str
    risks_and_limitations: list[str]
    rollback: str
    references: list[str]


class ExpertReviewItem(BaseModel):
    finding_id: str
    file_path: str
    start_line: int
    algorithm: str
    risk_level: RiskLevel
    state: MigrationStatus
    reason: str
    suggested_direction: str


class Approvals(BaseModel):
    patch_generation_approved: bool = False
    patch_application_approved: bool = False


class MigrationPlan(BaseModel):
    plan_id: str
    kyberlift_version: str
    created_at: datetime
    repository_id: str
    scan_id: str
    root: str
    local_go_toolchain: str | None  # needed later for verification; None = not found
    items: list[PlanItem]
    expert_review: list[ExpertReviewItem]
    not_requiring_migration: int
    approvals: Approvals
    notice: str = APPROVAL_NOTICE


def _local_go() -> str | None:
    go = shutil.which("go")
    if go is None:
        return None
    try:
        proc = subprocess.run([go, "version"], capture_output=True, text=True, timeout=20, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.strip() or None


def _state(results: list[PreconditionResult]) -> MigrationStatus:
    statuses = {r.status for r in results}
    if CheckStatus.NOT_SATISFIED in statuses:
        return MigrationStatus.BLOCKED
    if CheckStatus.UNKNOWN in statuses:
        return MigrationStatus.NEEDS_CONTEXT
    return MigrationStatus.READY_FOR_REVIEW


def _affected(recipe: Recipe, f: Finding, scan: ScanResult) -> list[str]:
    if recipe.transformation.kind == "go-mod-raise-go-line":
        mod = _module_for(f.file_path, scan.modules)
        return [mod.go_mod_path] if mod else []
    return [f.file_path]


def _candidates(f: Finding) -> list[Recipe]:
    rule = f.source_evidence.rule_id
    if f.source_evidence.evidence_type == "AST_RETURN_VALUE":
        # A group list returned by a helper is not in a tls.Config; no recipe edits it, so it goes to review.
        return []
    return [r for r in load_recipes().values() if rule in r.applies_to_rules and f.language in r.supported_languages]


def build_plan(scan: ScanResult, ctx: RiskContext | None = None) -> MigrationPlan:
    items: list[PlanItem] = []
    review: list[ExpertReviewItem] = []
    no_migration = 0
    for f in scan.findings:
        a = assess(f, ctx)
        if a.category in {Category.POST_QUANTUM, Category.UNCONFIRMED}:
            no_migration += 1
            continue
        planned = False
        for recipe in _candidates(f):
            results = check_preconditions(recipe, f, scan)
            applicability = results[0]  # by convention the first precondition says whether the recipe fits at all
            if recipe.recipe_id == "go-toolchain-pq-readiness" and applicability.status is not CheckStatus.SATISFIED:
                continue
            state = _state(results)
            items.append(
                PlanItem(
                    finding_id=f.finding_id,
                    file_path=f.file_path,
                    start_line=f.start_line,
                    algorithm=f.algorithm,
                    risk_level=a.risk_level,
                    recipe_id=recipe.recipe_id,
                    recipe_version=recipe.version,
                    recipe_name=recipe.name,
                    state=state,
                    why=f"{f.risk_rationale} {recipe.description}",
                    recommended_change=recipe.transformation.summary,
                    affected_files=_affected(recipe, f, scan),
                    preconditions=results,
                    blocking_reasons=[f"{r.id}: {r.detail}" for r in results if r.status is not CheckStatus.SATISFIED],
                    tests_required=recipe.verification_steps,
                    dependencies_on_other_systems=recipe.compatibility_requirements,
                    expected_security_property=recipe.expected_security_property,
                    risks_and_limitations=recipe.limitations,
                    rollback=recipe.rollback_instructions,
                    references=recipe.references,
                )
            )
            planned = True
        if not planned:
            undetermined = a.category is Category.UNDETERMINED
            review.append(
                ExpertReviewItem(
                    finding_id=f.finding_id,
                    file_path=f.file_path,
                    start_line=f.start_line,
                    algorithm=f.algorithm,
                    risk_level=a.risk_level,
                    state=MigrationStatus.NEEDS_CONTEXT if undetermined else MigrationStatus.CLASSIFIED,
                    reason=("Usage is not determined, so no migration can be planned yet. " if undetermined else "")
                    + a.automation.note,
                    suggested_direction=f.recommended_next_step,
                )
            )
    basis = "|".join(
        [scan.repository_id, *sorted(f"{i.finding_id}:{i.recipe_id}:{i.recipe_version}:{i.state}" for i in items)]
    )
    return MigrationPlan(
        plan_id="KLP-" + hashlib.sha256(basis.encode()).hexdigest()[:16],
        kyberlift_version=__version__,
        created_at=datetime.now(UTC),
        repository_id=scan.repository_id,
        scan_id=scan.scan_id,
        root=scan.root,
        local_go_toolchain=_local_go(),
        items=items,
        expert_review=review,
        not_requiring_migration=no_migration,
        approvals=Approvals(),
    )


def render_plan_text(p: MigrationPlan) -> str:
    out = [
        f"Kyberlift migration plan {p.plan_id}",
        f"repository {p.repository_id}   {p.root}",
        f"local Go toolchain: {p.local_go_toolchain or 'not found (needed for verification)'}",
        "",
        f"{len(p.items)} planned change(s), {len(p.expert_review)} finding(s) for expert review, "
        f"{p.not_requiring_migration} finding(s) needing no migration.",
        "",
    ]
    for n, i in enumerate(p.items, 1):
        out += [
            f"== Change {n}: {i.recipe_name}  [{i.state.value}]",
            f"   finding     {i.finding_id}  [{i.risk_level.value}] {i.algorithm}  at {i.file_path}:{i.start_line}",
            f"   recipe      {i.recipe_id} v{i.recipe_version}",
            f"   change      {i.recommended_change}",
            f"   why         {i.why}",
            f"   files       {', '.join(i.affected_files) or '(none resolved)'}",
            "   preconditions",
            *[f"     [{r.status.value}] {r.id}: {r.detail}" for r in i.preconditions],
            "   tests that must pass",
            *[f"     - {t}" for t in i.tests_required],
            "   depends on other systems",
            *[f"     - {d}" for d in i.dependencies_on_other_systems],
            f"   security    {i.expected_security_property}",
            "   risks and limitations",
            *[f"     - {x}" for x in i.risks_and_limitations],
            f"   rollback    {i.rollback}",
            "",
        ]
    if p.expert_review:
        out.append("== Expert review required (no automated recipe)")
        for e in p.expert_review:
            out += [
                f"   {e.finding_id}  [{e.risk_level.value}] {e.algorithm}  at {e.file_path}:{e.start_line}"
                f"  [{e.state.value}]",
                f"     reason     {e.reason}",
                f"     direction  {e.suggested_direction}",
            ]
        out.append("")
    out += [p.notice, ""]
    return "\n".join(out)
