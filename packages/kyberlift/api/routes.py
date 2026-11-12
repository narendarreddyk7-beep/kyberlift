"""API routes. Clients never send filesystem paths except when registering a repository,
and that path must resolve inside an approved workspace."""

# No `from __future__ import annotations` here: FastAPI must see the real Annotated dependency types.

import tempfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from kyberlift.api.app import ApiError
from kyberlift.api.config import Settings
from kyberlift.api.models import (
    AuditEvent,
    CryptoFinding,
    EvidenceArtifact,
    MigrationPlanRow,
    PatchRun,
    Repository,
    ScanRun,
    VerificationRun,
)
from kyberlift.cbom import build_inventory, to_cyclonedx, validation_errors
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
from kyberlift.recipe_engine import load_recipes
from kyberlift.scanner import AnalyzerError, ScanInputError, scan_path
from kyberlift.schema import RiskLevel, ScanResult
from kyberlift.verifier import verify_patch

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


def build_router(settings: Settings, session: Callable[[], Iterator[Session]], actor: Callable[..., str]) -> APIRouter:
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
        return VerificationOut(id=v.id, migration_id=v.patch_run_id, status=v.status, state=v.state,
                               executed_at=v.executed_at, verification=v.data,
                               evidence=[{"id": e.id, "kind": e.kind, "name": e.name, "sha256": e.sha256} for e in ev])  # fmt: skip

    @router.get("/verifications/{verification_id}", tags=["migrations"])
    def get_verification(verification_id: str, db: Db) -> VerificationOut:
        return verification_out(db, get_or_404(db, VerificationRun, verification_id, "Verification"))

    @router.get("/evidence/{evidence_id}", tags=["migrations"])
    def get_evidence(evidence_id: str, db: Db) -> dict[str, Any]:
        e = get_or_404(db, EvidenceArtifact, evidence_id, "Evidence artifact")
        return {"id": e.id, "verification_id": e.verification_run_id, "kind": e.kind, "name": e.name,
                "sha256": e.sha256, "created_at": e.created_at, "content": e.content}  # fmt: skip

    @router.get("/recipes", tags=["migrations"])
    def list_recipes() -> list[dict[str, Any]]:
        return [r.model_dump() for r in load_recipes().values()]

    return router
