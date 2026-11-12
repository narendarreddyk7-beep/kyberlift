"""Database schema (SQLAlchemy 2.0). Migrations live in infrastructure/migrations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _id() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON}


class Repository(Base):
    __tablename__ = "repositories"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    name: Mapped[str] = mapped_column(String(200))
    path: Mapped[str] = mapped_column(String(4096), unique=True)
    scanner_repository_id: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    scans: Mapped[list[ScanRun]] = relationship(back_populates="repository", cascade="all, delete-orphan")


class ScanRun(Base):
    __tablename__ = "scan_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20))  # COMPLETED | FAILED
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    findings_total: Mapped[int] = mapped_column(Integer, default=0)
    stats: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)  # full ScanResult
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    repository: Mapped[Repository] = relationship(back_populates="scans")
    findings: Mapped[list[CryptoFinding]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class Job(Base):
    """A unit of slow work (a scan, a preview, a verification) run by a background worker.

    Running these inside the HTTP request made large repositories time out behind a proxy.
    The request now validates and enqueues; the worker does the work and records the outcome.
    """

    __tablename__ = "jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    kind: Mapped[str] = mapped_column(String(20), index=True)  # scan | preview | verify
    status: Mapped[str] = mapped_column(String(20), index=True)  # QUEUED | RUNNING | SUCCEEDED | FAILED
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    request: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    step: Mapped[str | None] = mapped_column(String(200), nullable=True)  # what it is doing now
    done: Mapped[int | None] = mapped_column(Integer, nullable=True)  # units finished, when countable
    total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_kind: Mapped[str | None] = mapped_column(String(20), nullable=True)  # scan | migration | verification
    result_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor: Mapped[str] = mapped_column(String(64))
    worker: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CryptoFinding(Base):
    __tablename__ = "crypto_findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"), index=True)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    finding_id: Mapped[str] = mapped_column(String(32))
    fingerprint: Mapped[str] = mapped_column(String(64))
    file_path: Mapped[str] = mapped_column(String(4096))
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)
    algorithm: Mapped[str] = mapped_column(String(300))
    cryptographic_purpose: Mapped[str] = mapped_column(String(40))
    library: Mapped[str] = mapped_column(String(300))
    quantum_relevance: Mapped[str] = mapped_column(String(40))
    risk_level: Mapped[str] = mapped_column(String(20), index=True)
    confidence: Mapped[str] = mapped_column(String(10))
    migration_status: Mapped[str] = mapped_column(String(30))
    data: Mapped[dict[str, Any]] = mapped_column(JSON)  # full Finding
    scan: Mapped[ScanRun] = relationship(back_populates="findings")
    __table_args__ = (Index("ix_findings_repo_fingerprint", "repository_id", "fingerprint"),)


class MigrationPlanRow(Base):
    __tablename__ = "migration_plans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    plan_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    planned_changes: Mapped[int] = mapped_column(Integer)
    data: Mapped[dict[str, Any]] = mapped_column(JSON)


class PatchRun(Base):
    __tablename__ = "patch_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    migration_plan_id: Mapped[str] = mapped_column(ForeignKey("migration_plans.id", ondelete="CASCADE"))
    recipe_id: Mapped[str] = mapped_column(String(100))
    preview: Mapped[bool] = mapped_column(Boolean)
    status: Mapped[str] = mapped_column(String(20))  # PatchStatus
    state: Mapped[str] = mapped_column(String(30), index=True)  # MigrationStatus
    patch_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    data: Mapped[dict[str, Any]] = mapped_column(JSON)


class VerificationRun(Base):
    __tablename__ = "verification_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    patch_run_id: Mapped[str] = mapped_column(ForeignKey("patch_runs.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), index=True)  # VerificationStatus
    state: Mapped[str] = mapped_column(String(30))
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    data: Mapped[dict[str, Any]] = mapped_column(JSON)


class EvidenceArtifact(Base):
    __tablename__ = "evidence_artifacts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    verification_run_id: Mapped[str] = mapped_column(ForeignKey("verification_runs.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # evidence-report | patch | rollback | tests | generated-test
    name: Mapped[str] = mapped_column(String(4096))
    sha256: Mapped[str] = mapped_column(String(64))
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100))
    entity_type: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[str] = mapped_column(String(64))
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class PullRequestRow(Base):
    __tablename__ = "pull_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    patch_run_id: Mapped[str] = mapped_column(ForeignKey("patch_runs.id", ondelete="CASCADE"), index=True)
    verification_run_id: Mapped[str] = mapped_column(ForeignKey("verification_runs.id", ondelete="CASCADE"))
    github_repository: Mapped[str] = mapped_column(String(200))
    number: Mapped[int] = mapped_column(Integer)
    url: Mapped[str] = mapped_column(String(500))
    branch: Mapped[str] = mapped_column(String(255))
    base_branch: Mapped[str] = mapped_column(String(255))
    head_sha: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(20))  # OPEN | APPROVED | MERGED | CLOSED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    __table_args__ = (Index("ix_pull_requests_repo_number", "github_repository", "number", unique=True),)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20))  # viewer | operator | admin
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )  # sha256 of the cookie value; the value itself is never stored
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class RepositoryAccess(Base):
    __tablename__ = "repository_access"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    role: Mapped[str] = mapped_column(String(20))  # viewer | operator
    __table_args__ = (UniqueConstraint("user_id", "repository_id", name="uq_access_user_repo"),)
