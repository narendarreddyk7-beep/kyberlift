"""What each kind of background job actually does.

These are the slow steps that used to run inside the HTTP request. The request still does the
checks it can answer at once — access, repository state, whether the recipe exists — and raises
a normal API error for those. Anything that reaches a handler here has already passed them, so a
failure recorded on the job is a failure of the work itself.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kyberlift.api.config import WorkspaceError, check_workspace_path
from kyberlift.api.jobs import JobContext, JobFailed, JobKind, Outcome, Progress, handler
from kyberlift.api.models import (
    AuditEvent,
    CryptoFinding,
    EvidenceArtifact,
    Job,
    MigrationPlanRow,
    PatchRun,
    Repository,
    ScanRun,
    VerificationRun,
)
from kyberlift.migration_planner import build_plan
from kyberlift.patch_engine import (
    PatchError,
    PatchNotApproved,
    PatchStatus,
    PatchUsageError,
    generate_patch,
    write_artifacts,
)
from kyberlift.patch_engine.workspace import sha256_bytes
from kyberlift.scanner import AnalyzerError, ScanInputError, scan_path
from kyberlift.verifier import verify_patch

if TYPE_CHECKING:
    from sqlalchemy.orm import Session


def _repo(db: Session, job: Job, ctx: JobContext) -> tuple[Repository, Path]:
    """The repository and its path, re-checked against the approved workspaces: the list or the
    directory may have changed between enqueueing and running."""
    repo = db.get(Repository, job.repository_id)
    if repo is None:
        raise JobFailed("repository_gone", "The repository was removed before this job ran.")
    try:
        return repo, check_workspace_path(repo.path, ctx.settings)
    except WorkspaceError as exc:
        raise JobFailed(exc.code, str(exc)) from exc


def _audit(db: Session, job: Job, action: str, entity_type: str, entity_id: str, **detail: Any) -> None:
    db.add(AuditEvent(actor=job.actor, action=action, entity_type=entity_type, entity_id=entity_id, detail=detail))


@handler(JobKind.SCAN)
def run_scan(ctx: JobContext, db: Session, job: Job, progress: Progress) -> Outcome:
    repo, path = _repo(db, job, ctx)
    run = ScanRun(repository_id=repo.id, status="FAILED", stats={})
    db.add(run)
    db.flush()
    progress("reading source files")
    try:
        result = scan_path(path, repository_id=repo.scanner_repository_id)
    except (ScanInputError, AnalyzerError) as exc:
        run.error = str(exc)
        _audit(db, job, "scan.failed", "scan", run.id, error=str(exc))
        db.commit()
        code = "analyzer_failed" if isinstance(exc, AnalyzerError) else "scan_failed"
        raise JobFailed(code, str(exc)) from exc

    progress("storing findings", done=0, total=result.stats.findings_total)
    run.status, run.completed_at = "COMPLETED", result.completed_at
    run.findings_total, run.stats = result.stats.findings_total, result.stats.model_dump()
    run.result = result.model_dump(mode="json")
    for f in result.findings:
        db.add(CryptoFinding(
            scan_id=run.id, repository_id=repo.id, finding_id=f.finding_id, fingerprint=f.fingerprint,
            file_path=f.file_path, start_line=f.start_line, end_line=f.end_line, algorithm=f.algorithm,
            cryptographic_purpose=f.cryptographic_purpose.value, library=f.library,
            quantum_relevance=f.quantum_relevance.value, risk_level=f.risk_level.value,
            confidence=f.confidence.value, migration_status=f.migration_status.value,
            data=f.model_dump(mode="json"),
        ))  # fmt: skip
    progress("storing findings", done=result.stats.findings_total, total=result.stats.findings_total)
    _audit(db, job, "scan.completed", "scan", run.id, findings=result.stats.findings_total)
    db.commit()
    return Outcome("scan", run.id)


def store_patch(db: Session, repo: Repository, path: Path, recipe_id: str, patch: Any) -> PatchRun:
    plan = build_plan(scan_path(path, repository_id=repo.scanner_repository_id))
    plan_row = MigrationPlanRow(repository_id=repo.id, plan_id=plan.plan_id, planned_changes=len(plan.items),
                                data=plan.model_dump(mode="json"))  # fmt: skip
    db.add(plan_row)
    db.flush()
    run = PatchRun(repository_id=repo.id, migration_plan_id=plan_row.id, recipe_id=recipe_id, preview=patch.preview,
                   status=patch.status.value, state=patch.state.value, patch_sha256=patch.patch_sha256,
                   data=patch.model_dump(mode="json"))  # fmt: skip
    db.add(run)
    db.flush()
    return run


@handler(JobKind.PREVIEW)
def run_preview(ctx: JobContext, db: Session, job: Job, progress: Progress) -> Outcome:
    repo, path = _repo(db, job, ctx)
    recipe_id = str(job.request["recipe_id"])
    finding_ids = job.request.get("finding_ids")
    progress("building the patch in a private copy")
    try:
        patch = generate_patch(path, recipe_id, preview=True, finding_ids=finding_ids)
    except PatchUsageError as exc:
        raise JobFailed("invalid_selection", str(exc)) from exc
    except (PatchError, AnalyzerError, ScanInputError) as exc:
        raise JobFailed("preview_failed", str(exc)) from exc
    progress("recording the plan and the proposed change")
    run = store_patch(db, repo, path, recipe_id, patch)
    _audit(db, job, "migration.previewed", "migration", run.id, recipe=recipe_id, status=patch.status.value)
    db.commit()
    return Outcome("migration", run.id)


@handler(JobKind.VERIFY)
def run_verify(ctx: JobContext, db: Session, job: Job, progress: Progress) -> Outcome:
    repo, path = _repo(db, job, ctx)
    migration_id = str(job.request["migration_id"])
    approve_plan_id = str(job.request["approve_plan_id"])
    run = db.get(PatchRun, migration_id)
    if run is None:
        raise JobFailed("migration_gone", "The migration was removed before this job ran.")
    if run.status != PatchStatus.PREPARED.value:
        raise JobFailed("nothing_to_verify", "This migration has no prepared change to verify.")

    progress("rebuilding the approved patch")
    try:
        patch = generate_patch(path, run.recipe_id, approved_plan_id=approve_plan_id,
                               finding_ids=[a["finding_id"] for a in run.data["applied"]])  # fmt: skip
    except PatchNotApproved as exc:
        raise JobFailed("plan_not_approved", str(exc)) from exc
    except (PatchError, AnalyzerError, ScanInputError) as exc:
        raise JobFailed("patch_failed", str(exc)) from exc
    if patch.status is not PatchStatus.PREPARED or patch.patch_sha256 != run.patch_sha256:
        raise JobFailed("source_changed", "The source no longer produces the previewed patch. Preview again.")
    _audit(db, job, "migration.plan_approved", "migration", run.id, plan_id=approve_plan_id)

    progress("building and testing the code before and after the change")
    with tempfile.TemporaryDirectory(prefix="kyberlift-job-") as tmp:
        out = Path(tmp) / "patch"
        write_artifacts(patch, out)
        verification = verify_patch(path, out, ctx.settings.sandbox)
        artifacts = {
            p.relative_to(out).as_posix(): p.read_text(encoding="utf-8") for p in sorted(out.rglob("*")) if p.is_file()
        }

    progress("storing the evidence")
    run.preview, run.state, run.data = False, verification.state.value, patch.model_dump(mode="json")
    report = verification.model_dump_json(indent=2)
    row = VerificationRun(patch_run_id=run.id, status=verification.status.value, state=verification.state.value,
                          executed_at=verification.executed_at, data=verification.model_dump(mode="json"))  # fmt: skip
    db.add(row)
    db.flush()
    db.add(EvidenceArtifact(verification_run_id=row.id, kind="evidence-report", name="evidence.json",
                            sha256=sha256_bytes(report.encode()), content=report))  # fmt: skip
    for name, content in artifacts.items():
        db.add(EvidenceArtifact(verification_run_id=row.id, kind="patch-file", name=name,
                                sha256=sha256_bytes(content.encode()), content=content))  # fmt: skip
    _audit(db, job, "verification.completed", "verification", row.id, status=verification.status.value)
    db.commit()
    return Outcome("verification", row.id)
