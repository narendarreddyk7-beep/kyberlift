"""API routes. Clients never send filesystem paths except when registering a repository,
and that path must resolve inside an approved workspace."""

# No `from __future__ import annotations` here: FastAPI must see the real Annotated dependency types.

import tempfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from kyberlift import __version__
from kyberlift.ai_assistant import Assistant, make_provider
from kyberlift.api.app import ApiError
from kyberlift.api.config import Settings
from kyberlift.api.models import (
    AuditEvent,
    CryptoFinding,
    EvidenceArtifact,
    MigrationPlanRow,
    PatchRun,
    PullRequestRow,
    Repository,
    ScanRun,
    VerificationRun,
)
from kyberlift.cbom import build_inventory, to_cyclonedx, validation_errors
from kyberlift.crypto_graph import build_graph
from kyberlift.github_integration import (
    GitHubClient,
    GitHubError,
    GitHubNotConfigured,
    PullRequestRefused,
    open_pull_request,
)
from kyberlift.migration_planner import InvalidTransition, build_plan, transition
from kyberlift.patch_engine import (
    PatchError,
    PatchNotApproved,
    PatchStatus,
    PatchUsageError,
    generate_patch,
    write_artifacts,
)
from kyberlift.patch_engine.engine import Patch
from kyberlift.patch_engine.workspace import sha256_bytes
from kyberlift.recipe_engine import load_recipes
from kyberlift.risk_engine import DataSensitivity, Exposure, RiskContext, assess, build_report, render_markdown
from kyberlift.scanner import AnalyzerError, ScanInputError, scan_path
from kyberlift.schema import MigrationStatus, RiskLevel, ScanResult
from kyberlift.verifier import verify_patch
from kyberlift.verifier.engine import Verification

_STRICT = ConfigDict(extra="forbid")


class RepositoryIn(BaseModel):
    model_config = _STRICT
    name: str = Field(min_length=1, max_length=200, pattern=r"^[\w .\-/]+$")
    path: str = Field(min_length=1, max_length=4096)


class RepositoryOut(BaseModel):
    id: str
    name: str
    path: str
    created_at: datetime
    scan_count: int = 0
    last_scan_id: str | None = None


class ScanIn(BaseModel):
    model_config = _STRICT
    repository_id: str


class ScanOut(BaseModel):
    id: str
    repository_id: str
    status: str
    started_at: datetime
    completed_at: datetime | None
    findings_total: int
    stats: dict[str, Any]
    error: str | None


class PreviewIn(BaseModel):
    model_config = _STRICT
    repository_id: str
    recipe_id: str
    finding_ids: list[str] | None = Field(default=None, max_length=500)


class PullRequestIn(BaseModel):
    model_config = _STRICT
    verification_id: str
    github_repository: str = Field(min_length=3, max_length=200, pattern=r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
    approve: bool = Field(
        description="Must be true. Sending it is the approval to create a branch and open a pull request."
    )
    draft: bool = False


def pr_out(p: Any) -> dict[str, Any]:
    return {"id": p.id, "github_repository": p.github_repository, "number": p.number, "url": p.url, "branch": p.branch,
            "base_branch": p.base_branch, "head_sha": p.head_sha, "state": p.state, "created_at": p.created_at,
            "updated_at": p.updated_at}  # fmt: skip


class ExplainIn(BaseModel):
    model_config = _STRICT
    scan_id: str
    finding_id: str
    include_code: bool = Field(
        default=False,
        description="Also send the code excerpt. Ignored for external providers unless the operator allowed it.",
    )


class VerifyIn(BaseModel):
    model_config = _STRICT
    approve_plan_id: str = Field(description="Id of the plan shown by the preview. Sending it is the approval.")


class MigrationOut(BaseModel):
    id: str
    repository_id: str
    recipe_id: str
    preview: bool
    status: str
    state: str
    plan_id: str
    created_at: datetime
    plan: dict[str, Any]
    patch: dict[str, Any]
    verification_ids: list[str]


class VerificationOut(BaseModel):
    id: str
    migration_id: str
    status: str
    state: str
    executed_at: datetime
    verification: dict[str, Any]
    evidence: list[dict[str, str]]
    pull_request: dict[str, Any] | None = None


def resolve_workspace_path(raw: str, settings: Settings) -> Path:
    """Return the real path of a directory inside an approved workspace, or refuse.

    ``resolve()`` follows symlinks first, so a link inside a workspace that points
    outside it is rejected, as are ``..`` segments and relative paths.
    """
    if "\0" in raw:
        raise ApiError(422, "invalid_path", "The path is not valid.")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise ApiError(422, "invalid_path", "The path must be absolute.")
    if not settings.workspaces:
        raise ApiError(403, "no_workspaces", "No approved workspace is configured (KYBERLIFT_WORKSPACES).")
    try:
        real = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ApiError(422, "invalid_path", "The path does not exist.") from exc
    if not real.is_dir():
        raise ApiError(422, "invalid_path", "The path is not a directory.")
    if not any(real == root or real.is_relative_to(root) for root in settings.workspaces):
        raise ApiError(403, "outside_workspace", "The path is outside the approved workspaces.")
    return real


def build_router(
    settings: Settings,
    session: Callable[[], Iterator[Session]],
    actor: Callable[..., str],
    github_transport: Any = None,
    ai_transport: Any = None,
) -> APIRouter:
    router = APIRouter(dependencies=[Depends(actor)])
    Db = Annotated[Session, Depends(session)]
    Who = Annotated[str, Depends(actor)]

    def audit(db: Session, who: str, action: str, entity_type: str, entity_id: str, **detail: Any) -> None:
        db.add(AuditEvent(actor=who, action=action, entity_type=entity_type, entity_id=entity_id, detail=detail))

    def get_or_404(db: Session, model: type[Any], ident: str, what: str) -> Any:
        row = db.get(model, ident)
        if row is None:
            raise ApiError(404, "not_found", f"{what} not found.")
        return row

    def repo_out(db: Session, r: Repository) -> RepositoryOut:
        scans = db.scalars(
            select(ScanRun).where(ScanRun.repository_id == r.id).order_by(ScanRun.started_at.desc())
        ).all()
        return RepositoryOut(id=r.id, name=r.name, path=r.path, created_at=r.created_at, scan_count=len(scans),
                             last_scan_id=scans[0].id if scans else None)  # fmt: skip

    def scan_out(s: ScanRun) -> ScanOut:
        return ScanOut(id=s.id, repository_id=s.repository_id, status=s.status, started_at=s.started_at,
                       completed_at=s.completed_at, findings_total=s.findings_total, stats=s.stats, error=s.error)  # fmt: skip

    def repo_path(r: Repository) -> Path:
        # Re-checked on every use: the workspace list or the directory may have changed since registration.
        return resolve_workspace_path(r.path, settings)

    # ---- repositories ----------------------------------------------------

    @router.post("/repositories", status_code=201, tags=["repositories"])
    def register_repository(body: RepositoryIn, db: Db, who: Who) -> RepositoryOut:
        real = resolve_workspace_path(body.path, settings)
        if db.scalar(select(Repository).where(Repository.path == str(real))) is not None:
            raise ApiError(409, "already_registered", "This directory is already registered.")
        from kyberlift.scanner.service import default_repository_id

        repo = Repository(name=body.name, path=str(real), scanner_repository_id=default_repository_id(real))
        db.add(repo)
        db.flush()
        audit(db, who, "repository.registered", "repository", repo.id, path=str(real))
        db.commit()
        return repo_out(db, repo)

    @router.get("/repositories", tags=["repositories"])
    def list_repositories(db: Db) -> list[RepositoryOut]:
        return [repo_out(db, r) for r in db.scalars(select(Repository).order_by(Repository.created_at)).all()]

    @router.get("/repositories/{repository_id}", tags=["repositories"])
    def get_repository(repository_id: str, db: Db) -> RepositoryOut:
        return repo_out(db, get_or_404(db, Repository, repository_id, "Repository"))

    # ---- scans -----------------------------------------------------------

    @router.post("/scans", status_code=201, tags=["scans"])
    def start_scan(body: ScanIn, db: Db, who: Who) -> ScanOut:
        repo = get_or_404(db, Repository, body.repository_id, "Repository")
        run = ScanRun(repository_id=repo.id, status="FAILED", stats={})
        db.add(run)
        db.flush()
        try:
            result = scan_path(repo_path(repo), repository_id=repo.scanner_repository_id)
        except (ScanInputError, AnalyzerError) as exc:
            run.error, run.completed_at = str(exc), datetime.now(UTC)
            audit(db, who, "scan.failed", "scan", run.id, error=str(exc))
            db.commit()
            raise ApiError(502 if isinstance(exc, AnalyzerError) else 409, "scan_failed", str(exc)) from exc
        run.status, run.completed_at = "COMPLETED", result.completed_at
        run.findings_total, run.stats = result.stats.findings_total, result.stats.model_dump()
        run.result = result.model_dump(mode="json")
        for f in result.findings:
            db.add(CryptoFinding(
                scan_id=run.id, repository_id=repo.id, finding_id=f.finding_id, fingerprint=f.fingerprint,
                file_path=f.file_path, start_line=f.start_line, end_line=f.end_line, algorithm=f.algorithm,
                cryptographic_purpose=f.cryptographic_purpose.value, library=f.library,
                quantum_relevance=f.quantum_relevance.value, risk_level=f.risk_level.value,
                confidence=f.confidence.value, migration_status=f.migration_status.value, data=f.model_dump(mode="json"),
            ))  # fmt: skip
        audit(db, who, "scan.completed", "scan", run.id, findings=result.stats.findings_total)
        db.commit()
        return scan_out(run)

    @router.get("/scans", tags=["scans"])
    def list_scans(
        db: Db, repository_id: str | None = None, limit: Annotated[int, Query(ge=1, le=200)] = 50
    ) -> list[ScanOut]:
        q = select(ScanRun).order_by(ScanRun.started_at.desc()).limit(limit)
        if repository_id:
            q = q.where(ScanRun.repository_id == repository_id)
        return [scan_out(s) for s in db.scalars(q).all()]

    @router.get("/scans/{scan_id}", tags=["scans"])
    def get_scan(scan_id: str, db: Db) -> ScanOut:
        return scan_out(get_or_404(db, ScanRun, scan_id, "Scan"))

    @router.get("/scans/{scan_id}/findings", tags=["scans"])
    def scan_findings(
        scan_id: str, db: Db, risk_level: RiskLevel | None = None, purpose: str | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200, offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:  # fmt: skip
        get_or_404(db, ScanRun, scan_id, "Scan")
        q = select(CryptoFinding).where(CryptoFinding.scan_id == scan_id)
        if risk_level:
            q = q.where(CryptoFinding.risk_level == risk_level.value)
        if purpose:
            q = q.where(CryptoFinding.cryptographic_purpose == purpose)
        rows = db.scalars(q.order_by(CryptoFinding.file_path, CryptoFinding.start_line)).all()
        return {"total": len(rows), "items": [r.data for r in rows[offset : offset + limit]]}

    @router.get("/scans/{scan_id}/cbom", tags=["scans"])
    def scan_cbom(scan_id: str, db: Db) -> dict[str, Any]:
        run = get_or_404(db, ScanRun, scan_id, "Scan")
        if run.result is None:
            raise ApiError(409, "scan_failed", "This scan did not complete, so it has no CBOM.")
        bom = to_cyclonedx(build_inventory(ScanResult.model_validate(run.result)))
        errors = validation_errors(bom)
        if errors:
            raise ApiError(500, "cbom_invalid", "The generated CBOM failed CycloneDX validation.")
        return bom

    # ---- migrations ------------------------------------------------------

    def migration_out(db: Session, p: PatchRun) -> MigrationOut:
        plan = db.get(MigrationPlanRow, p.migration_plan_id)
        assert plan is not None
        ids = db.scalars(select(VerificationRun.id).where(VerificationRun.patch_run_id == p.id)).all()
        return MigrationOut(id=p.id, repository_id=p.repository_id, recipe_id=p.recipe_id, preview=p.preview,
                            status=p.status, state=p.state, plan_id=plan.plan_id, created_at=p.created_at,
                            plan=plan.data, patch=p.data, verification_ids=list(ids))  # fmt: skip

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

    @router.post("/migrations/preview", status_code=201, tags=["migrations"])
    def preview_migration(body: PreviewIn, db: Db, who: Who) -> MigrationOut:
        """Plan and dry-run a recipe. Nothing is written to the repository and no approval is recorded."""
        repo = get_or_404(db, Repository, body.repository_id, "Repository")
        if body.recipe_id not in load_recipes():
            raise ApiError(422, "unknown_recipe", f"Unknown recipe. Available: {', '.join(load_recipes())}.")
        path = repo_path(repo)
        try:
            patch = generate_patch(path, body.recipe_id, preview=True, finding_ids=body.finding_ids)
        except PatchUsageError as exc:
            raise ApiError(422, "invalid_selection", str(exc)) from exc
        except (PatchError, AnalyzerError, ScanInputError) as exc:
            raise ApiError(409, "preview_failed", str(exc)) from exc
        run = store_patch(db, repo, path, body.recipe_id, patch)
        audit(db, who, "migration.previewed", "migration", run.id, recipe=body.recipe_id, status=patch.status.value)
        db.commit()
        return migration_out(db, run)

    @router.get("/migrations/{migration_id}", tags=["migrations"])
    def get_migration(migration_id: str, db: Db) -> MigrationOut:
        return migration_out(db, get_or_404(db, PatchRun, migration_id, "Migration"))

    @router.post("/migrations/{migration_id}/verify", status_code=201, tags=["migrations"])
    def verify_migration(migration_id: str, body: VerifyIn, db: Db, who: Who) -> VerificationOut:
        """Approve the previewed plan, prepare the patch and verify it in an isolated copy.

        Code is executed only for Kyberlift's own fixtures; other sources come back BLOCKED.
        """
        run = get_or_404(db, PatchRun, migration_id, "Migration")
        if run.status != PatchStatus.PREPARED.value:
            raise ApiError(409, "nothing_to_verify", "This migration has no prepared change to verify.")
        repo = get_or_404(db, Repository, run.repository_id, "Repository")
        path = repo_path(repo)
        try:
            patch = generate_patch(path, run.recipe_id, approved_plan_id=body.approve_plan_id,
                                   finding_ids=[a["finding_id"] for a in run.data["applied"]])  # fmt: skip
        except PatchNotApproved as exc:
            raise ApiError(409, "plan_not_approved", str(exc)) from exc
        except (PatchError, AnalyzerError, ScanInputError) as exc:
            raise ApiError(409, "patch_failed", str(exc)) from exc
        if patch.status is not PatchStatus.PREPARED or patch.patch_sha256 != run.patch_sha256:
            raise ApiError(409, "source_changed", "The source no longer produces the previewed patch. Preview again.")
        audit(db, who, "migration.plan_approved", "migration", run.id, plan_id=body.approve_plan_id)
        with tempfile.TemporaryDirectory(prefix="kyberlift-api-") as tmp:
            out = Path(tmp) / "patch"
            write_artifacts(patch, out)
            verification = verify_patch(path, out)
            artifacts = {
                p.relative_to(out).as_posix(): p.read_text(encoding="utf-8")
                for p in sorted(out.rglob("*"))
                if p.is_file()
            }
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
        audit(db, who, "verification.completed", "verification", row.id, status=verification.status.value)
        db.commit()
        return verification_out(db, row)

    def verification_out(db: Session, v: VerificationRun) -> VerificationOut:
        ev = db.scalars(
            select(EvidenceArtifact).where(EvidenceArtifact.verification_run_id == v.id).order_by(EvidenceArtifact.name)
        ).all()
        pr = db.scalar(select(PullRequestRow).where(PullRequestRow.verification_run_id == v.id))
        return VerificationOut(id=v.id, migration_id=v.patch_run_id, status=v.status, state=v.state,
                               executed_at=v.executed_at, verification=v.data,
                               evidence=[{"id": e.id, "kind": e.kind, "name": e.name, "sha256": e.sha256} for e in ev],
                               pull_request=pr_out(pr) if pr else None)  # fmt: skip

    @router.get("/verifications/{verification_id}", tags=["migrations"])
    def get_verification(verification_id: str, db: Db) -> VerificationOut:
        return verification_out(db, get_or_404(db, VerificationRun, verification_id, "Verification"))

    @router.get("/evidence/{evidence_id}", tags=["migrations"])
    def get_evidence(evidence_id: str, db: Db) -> dict[str, Any]:
        e = get_or_404(db, EvidenceArtifact, evidence_id, "Evidence artifact")
        return {"id": e.id, "verification_id": e.verification_run_id, "kind": e.kind, "name": e.name,
                "sha256": e.sha256, "created_at": e.created_at, "content": e.content}  # fmt: skip

    # ---- read models for the dashboard -----------------------------------

    def stored_result(db: Session, scan_id: str) -> tuple[ScanRun, ScanResult]:
        run = get_or_404(db, ScanRun, scan_id, "Scan")
        if run.result is None:
            raise ApiError(409, "scan_failed", "This scan did not complete.")
        return run, ScanResult.model_validate(run.result)

    def latest_scans(db: Session) -> dict[str, ScanRun]:
        """Most recent completed scan of each repository."""
        latest: dict[str, ScanRun] = {}
        for s in db.scalars(select(ScanRun).where(ScanRun.status == "COMPLETED").order_by(ScanRun.started_at)).all():
            latest[s.repository_id] = s
        return latest

    @router.get("/dashboard", tags=["dashboard"])
    def dashboard(db: Db) -> dict[str, Any]:
        """Counts computed from stored rows only. Findings are those of each repository's latest completed scan."""
        names = {r.id: r.name for r in db.scalars(select(Repository)).all()}
        latest = latest_scans(db)
        by_risk: dict[str, int] = {}
        if latest:
            rows = db.execute(
                select(CryptoFinding.risk_level, func.count()).where(CryptoFinding.scan_id.in_([s.id for s in latest.values()]))
                .group_by(CryptoFinding.risk_level)
            ).all()  # fmt: skip
            by_risk = {level: n for level, n in rows}
        recent = db.scalars(select(ScanRun).order_by(ScanRun.started_at.desc()).limit(8)).all()
        patches = db.scalars(select(PatchRun)).all()
        verifications = db.scalars(select(VerificationRun)).all()
        return {
            "repositories": len(names),
            "scans": db.scalar(select(func.count()).select_from(ScanRun)) or 0,
            "findings_total": sum(by_risk.values()),
            "findings_by_risk": by_risk,
            "findings_requiring_review": sum(
                n for lvl, n in by_risk.items() if lvl in {"CRITICAL", "HIGH", "MEDIUM", "UNKNOWN"}
            ),
            "active_migration_plans": sum(
                1 for p in patches if p.status == "PREPARED" and p.state == "READY_FOR_REVIEW"
            ),
            "successful_verifications": sum(1 for v in verifications if v.status == "PASSED"),
            "blocked_migrations": sum(1 for v in verifications if v.status in {"BLOCKED", "FAILED"}),
            "recent_scans": [
                {**scan_out(s).model_dump(mode="json"), "repository_name": names.get(s.repository_id, "")}
                for s in recent
            ],
        }

    @router.get("/findings", tags=["dashboard"])
    def all_findings(db: Db, repository_id: str | None = None) -> dict[str, Any]:
        """Findings of the latest completed scan of each repository (filtering and sorting happen in the UI)."""
        names = {r.id: r.name for r in db.scalars(select(Repository)).all()}
        items: list[dict[str, Any]] = []
        for repo_id, s in latest_scans(db).items():
            if repository_id and repo_id != repository_id:
                continue
            rows = db.scalars(
                select(CryptoFinding)
                .where(CryptoFinding.scan_id == s.id)
                .order_by(CryptoFinding.file_path, CryptoFinding.start_line)
            ).all()
            items += [
                {**r.data, "scan_run_id": s.id, "repository_name": names.get(repo_id, ""), "repository_row_id": repo_id}
                for r in rows
            ]
        return {"total": len(items), "items": items}

    @router.get("/scans/{scan_id}/findings/{finding_id}", tags=["scans"])
    def finding_detail(scan_id: str, finding_id: str, db: Db) -> dict[str, Any]:
        run, result = stored_result(db, scan_id)
        finding = next((f for f in result.findings if f.finding_id == finding_id), None)
        if finding is None:
            raise ApiError(404, "not_found", "Finding not found.")
        plan = build_plan(result)
        excerpt: dict[str, Any] = {"available": False, "reason": "", "start_line": 0, "lines": []}
        try:
            root = repo_path(get_or_404(db, Repository, run.repository_id, "Repository"))
            target = (root / finding.file_path).resolve()
            if not target.is_relative_to(root) or not target.is_file() or target.stat().st_size > 1_048_576:
                raise ApiError(409, "excerpt_unavailable", "file is missing, too large or outside the repository")
            lines = target.read_text(encoding="utf-8", errors="replace").split("\n")
            first = max(1, finding.start_line - 4)
            last = min(len(lines), finding.end_line + 4)
            current = lines[finding.start_line - 1].strip() if finding.start_line <= len(lines) else ""
            if current != finding.source_evidence.snippet.split("\n")[0].strip():
                raise ApiError(409, "excerpt_unavailable", "the file changed since this scan; scan again")
            excerpt = {"available": True, "reason": "", "start_line": first, "lines": lines[first - 1 : last]}
        except ApiError as exc:
            excerpt["reason"] = exc.message
        return {
            "finding": finding.model_dump(mode="json"),
            "assessment": assess(finding).model_dump(mode="json"),
            "plan_items": [i.model_dump(mode="json") for i in plan.items if i.finding_id == finding_id],
            "expert_review": [e.model_dump(mode="json") for e in plan.expert_review if e.finding_id == finding_id],
            "excerpt": excerpt,
            "repository_id": run.repository_id,
        }

    def risk_context(
        data_sensitivity: DataSensitivity | None, exposure: Exposure | None, long_lived: bool | None
    ) -> RiskContext:
        return RiskContext(data_sensitivity=data_sensitivity or DataSensitivity.UNKNOWN, exposure=exposure or Exposure.UNKNOWN,
                           long_lived_signatures=long_lived)  # fmt: skip

    @router.get("/scans/{scan_id}/report", tags=["scans"])
    def scan_report(scan_id: str, db: Db, data_sensitivity: DataSensitivity | None = None, exposure: Exposure | None = None,
                    long_lived_signatures: bool | None = None) -> dict[str, Any]:  # fmt: skip
        _, result = stored_result(db, scan_id)
        return build_report(result, risk_context(data_sensitivity, exposure, long_lived_signatures)).model_dump(
            mode="json"
        )

    @router.get("/scans/{scan_id}/report.md", tags=["scans"], response_class=PlainTextResponse)
    def scan_report_markdown(scan_id: str, db: Db, data_sensitivity: DataSensitivity | None = None,
                             exposure: Exposure | None = None, long_lived_signatures: bool | None = None) -> str:  # fmt: skip
        _, result = stored_result(db, scan_id)
        return render_markdown(build_report(result, risk_context(data_sensitivity, exposure, long_lived_signatures)))

    @router.get("/scans/{scan_id}/graph", tags=["scans"])
    def scan_graph(scan_id: str, db: Db) -> dict[str, Any]:
        _, result = stored_result(db, scan_id)
        return build_graph(result).model_dump(mode="json")

    @router.get("/scans/{scan_id}/plan", tags=["scans"])
    def scan_plan(scan_id: str, db: Db) -> dict[str, Any]:
        """The migration plan for the stored scan result (read-only; nothing is generated)."""
        _, result = stored_result(db, scan_id)
        return build_plan(result).model_dump(mode="json")

    @router.get("/scans/{scan_id}/result", tags=["scans"])
    def scan_result(scan_id: str, db: Db) -> dict[str, Any]:
        run, _ = stored_result(db, scan_id)
        assert run.result is not None
        return run.result

    @router.get("/migrations", tags=["migrations"])
    def list_migrations(db: Db, repository_id: str | None = None) -> list[dict[str, Any]]:
        names = {r.id: r.name for r in db.scalars(select(Repository)).all()}
        q = select(PatchRun).order_by(PatchRun.created_at.desc()).limit(200)
        if repository_id:
            q = q.where(PatchRun.repository_id == repository_id)
        out = []
        for p in db.scalars(q).all():
            vs = db.scalars(
                select(VerificationRun)
                .where(VerificationRun.patch_run_id == p.id)
                .order_by(VerificationRun.executed_at.desc())
            ).all()
            out.append({"id": p.id, "repository_id": p.repository_id, "repository_name": names.get(p.repository_id, ""),
                        "recipe_id": p.recipe_id, "status": p.status, "state": p.state, "preview": p.preview,
                        "created_at": p.created_at, "changes": len(p.data.get("applied", [])),
                        "latest_verification": {"id": vs[0].id, "status": vs[0].status} if vs else None})  # fmt: skip
        return out

    @router.get("/verifications", tags=["migrations"])
    def list_verifications(db: Db) -> list[dict[str, Any]]:
        rows = db.scalars(select(VerificationRun).order_by(VerificationRun.executed_at.desc()).limit(200)).all()
        return [{"id": v.id, "migration_id": v.patch_run_id, "status": v.status, "state": v.state,
                 "executed_at": v.executed_at, "summary": v.data.get("summary", ""),
                 "recipe_id": v.data.get("recipe_id", "")} for v in rows]  # fmt: skip

    @router.get("/settings", tags=["system"])
    def read_settings() -> dict[str, Any]:
        """Effective configuration. Read-only: settings are changed through environment variables."""
        return {
            "version": __version__,
            "approved_workspaces": [str(w) for w in settings.workspaces],
            "authentication": "bearer token" if settings.api_token else "disabled (local single-user mode)",
            "database": settings.database_url.split("://")[0],
            "scanner": {"languages": ["go"], "max_file_size_bytes": 1_048_576, "max_files": 20_000,
                        "ignored_directories": ["vendor", "node_modules", "testdata", "third_party", ".*", "_*"]},
            "verification": "Kyberlift's own fixtures only (no sandbox for other code yet)",
            "github_integration": {**settings.github.status(), "note": "Pull requests can be opened for PASSED verifications."
                                   if settings.github.app_configured else "Set KYBERLIFT_GITHUB_APP_ID and KYBERLIFT_GITHUB_PRIVATE_KEY_FILE, then restart the API."},
            "ai_assistant": {**settings.ai.status(), "note": (
                "Explanations are available on finding pages. Results are advisory; the deterministic analysis is authoritative."
                if settings.ai.status()["configured"] else
                "Off. Nothing is sent to any AI service. Set KYBERLIFT_AI_PROVIDER and KYBERLIFT_AI_MODEL to enable.")},
        }  # fmt: skip

    # ---- AI explanations (optional) ---------------------------------------

    @router.get("/ai/status", tags=["ai"])
    def ai_status() -> dict[str, Any]:
        return settings.ai.status()

    @router.post("/ai/explain", tags=["ai"])
    def ai_explain(body: ExplainIn, db: Db, who: Who) -> dict[str, Any]:
        """Deterministic explanation plus, when configured, an advisory AI explanation."""
        run, result = stored_result(db, body.scan_id)
        finding = next((f for f in result.findings if f.finding_id == body.finding_id), None)
        if finding is None:
            raise ApiError(404, "not_found", "Finding not found.")
        code = None
        if body.include_code:
            detail = finding_detail(body.scan_id, body.finding_id, db)
            ex = detail["excerpt"]
            code = "\n".join(ex["lines"]) if ex["available"] else finding.source_evidence.snippet
        assistant = Assistant(settings.ai, make_provider(settings.ai, ai_transport))
        out = assistant.explain_finding(finding, include_code=body.include_code, code=code)
        if out.ai_used or out.input_sha256:
            audit(db, who, "ai.explain", "finding", finding.finding_id, provider=out.provider, model=out.model,
                  external=out.external, code_sent=out.code_sent, input_sha256=out.input_sha256, ok=out.ai_used)  # fmt: skip
            db.commit()
        return out.model_dump(mode="json")

    # ---- GitHub -----------------------------------------------------------

    def github() -> GitHubClient:
        if not settings.github.app_configured:
            raise ApiError(503, "github_not_configured", "GitHub App is not configured on the server.")
        return GitHubClient(settings.github, transport=github_transport)

    @router.get("/github/status", tags=["github"])
    def github_status() -> dict[str, Any]:
        return settings.github.status()

    @router.get("/github/repositories", tags=["github"])
    def github_repositories() -> list[str]:
        """Repositories the GitHub App was explicitly granted. Only these can receive pull requests."""
        try:
            with github() as gh:
                return gh.accessible_repositories()
        except GitHubNotConfigured as exc:
            raise ApiError(503, "github_not_configured", str(exc)) from exc
        except GitHubError as exc:
            raise ApiError(502, "github_error", str(exc)) from exc

    @router.post("/migrations/{migration_id}/pull-request", status_code=201, tags=["github"])
    def create_pull_request(migration_id: str, body: PullRequestIn, db: Db, who: Who) -> dict[str, Any]:
        """Open a pull request for a PASSED verification. Never merges; never overwrites a branch."""
        run = get_or_404(db, PatchRun, migration_id, "Migration")
        v = get_or_404(db, VerificationRun, body.verification_id, "Verification")
        if v.patch_run_id != run.id:
            raise ApiError(422, "wrong_verification", "This verification belongs to a different migration.")
        if not body.approve:
            raise ApiError(422, "approval_required", "Set approve to true to open a pull request.")
        existing = db.scalar(select(PullRequestRow).where(PullRequestRow.patch_run_id == run.id))
        if existing is not None:
            raise ApiError(409, "pull_request_exists", f"A pull request already exists: {existing.url}")
        try:
            transition(MigrationStatus(run.state), MigrationStatus.PULL_REQUEST_OPENED)
        except InvalidTransition as exc:
            raise ApiError(
                409, "not_verified", f"Only a verified migration can become a pull request ({run.state})."
            ) from exc
        repo = get_or_404(db, Repository, run.repository_id, "Repository")
        try:
            with github() as gh:
                result = open_pull_request(
                    gh, patch=Patch.model_validate(run.data), verification=Verification.model_validate(v.data),
                    local_root=repo_path(repo), github_repository=body.github_repository, approve=body.approve,
                    draft=body.draft,
                )  # fmt: skip
        except PullRequestRefused as exc:
            audit(db, who, "pull_request.refused", "migration", run.id, reason=str(exc))
            db.commit()
            raise ApiError(409, "pull_request_refused", str(exc)) from exc
        except GitHubNotConfigured as exc:
            raise ApiError(503, "github_not_configured", str(exc)) from exc
        except GitHubError as exc:
            audit(db, who, "pull_request.github_error", "migration", run.id, status=exc.status)
            db.commit()
            raise ApiError(502, "github_error", str(exc)) from exc
        row = PullRequestRow(patch_run_id=run.id, verification_run_id=v.id, github_repository=result.github_repository,
                             number=result.number, url=result.url, branch=result.branch, base_branch=result.base_branch,
                             head_sha=result.head_sha, state="OPEN")  # fmt: skip
        db.add(row)
        run.state = MigrationStatus.PULL_REQUEST_OPENED.value
        db.flush()
        audit(db, who, "pull_request.opened", "pull_request", row.id, url=result.url, approved_by=who, draft=body.draft)
        db.commit()
        return pr_out(row)

    @router.get("/recipes", tags=["migrations"])
    def list_recipes() -> list[dict[str, Any]]:
        return [r.model_dump() for r in load_recipes().values()]

    return router
