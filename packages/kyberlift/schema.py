"""Shared finding schema.

Every language analyzer must produce data that normalises into these models,
so the risk engine, CBOM generator, planner and API can stay language-neutral.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

# 1.1: TLS findings carry receiver / MaxVersion / enclosing-function attributes, and a literal whose
# groups are always replaced by a later assignment is no longer reported separately.
SCHEMA_VERSION = "1.1"

COVERAGE_NOTICE = (
    "Kyberlift reports only the cryptographic patterns its rules recognise in the files it could "
    "parse. It does not prove the absence of other cryptographic usage (dependencies, generated "
    "code, reflection, configuration files, runtime negotiation and unsupported APIs are not covered)."
)


class CryptographicPurpose(StrEnum):
    KEY_ESTABLISHMENT = "KEY_ESTABLISHMENT"
    KEY_ENCAPSULATION = "KEY_ENCAPSULATION"
    DIGITAL_SIGNATURE = "DIGITAL_SIGNATURE"
    PUBLIC_KEY_ENCRYPTION = "PUBLIC_KEY_ENCRYPTION"
    KEY_GENERATION = "KEY_GENERATION"
    CERTIFICATE_USAGE = "CERTIFICATE_USAGE"
    TLS_CONFIGURATION = "TLS_CONFIGURATION"
    POST_QUANTUM_USAGE = "POST_QUANTUM_USAGE"
    UNKNOWN = "UNKNOWN"


class QuantumRelevance(StrEnum):
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"  # relies on RSA / (EC)DH / (EC)DSA style assumptions
    HYBRID_POST_QUANTUM = "HYBRID_POST_QUANTUM"  # classical + ML-KEM hybrid enabled or offered
    POST_QUANTUM = "POST_QUANTUM"  # NIST-standardised PQ algorithm
    CONTEXT_DEPENDENT = "CONTEXT_DEPENDENT"  # depends on toolchain / runtime / peer
    NOT_DETERMINED = "NOT_DETERMINED"  # evidence is insufficient


class RiskLevel(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"
    UNKNOWN = "UNKNOWN"


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class DetectionKind(StrEnum):
    CONFIRMED_CALL = "CONFIRMED_CALL"
    API_REFERENCE = "API_REFERENCE"
    CONFIGURATION = "CONFIGURATION"
    HEURISTIC_METHOD_CALL = "HEURISTIC_METHOD_CALL"
    IMPORT_ONLY = "IMPORT_ONLY"


class MigrationStatus(StrEnum):
    DISCOVERED = "DISCOVERED"
    CLASSIFIED = "CLASSIFIED"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"
    READY_FOR_REVIEW = "READY_FOR_REVIEW"
    PATCH_PREPARED = "PATCH_PREPARED"
    VERIFICATION_PENDING = "VERIFICATION_PENDING"
    VERIFIED = "VERIFIED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    PULL_REQUEST_OPENED = "PULL_REQUEST_OPENED"
    APPROVED = "APPROVED"
    MERGED = "MERGED"
    BLOCKED = "BLOCKED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class SourceEvidence(BaseModel):
    """What the analyzer actually observed, kept apart from what it assumed."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    detection_kind: DetectionKind
    evidence_type: str
    symbol: str
    operation: str | None = None
    snippet: str
    start_column: int
    in_test_file: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)
    assumptions: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    fingerprint: str
    repository_id: str
    scan_id: str
    language: str
    file_path: str
    start_line: int
    end_line: int
    algorithm: str
    cryptographic_purpose: CryptographicPurpose
    library: str
    source_evidence: SourceEvidence
    quantum_relevance: QuantumRelevance
    risk_level: RiskLevel
    risk_rationale: str
    confidence: Confidence
    explanation: str
    recommended_next_step: str
    migration_status: MigrationStatus


class SkippedPath(BaseModel):
    path: str
    reason: str


class ParseErrorRecord(BaseModel):
    file_path: str
    message: str


class ModuleInfo(BaseModel):
    go_mod_path: str
    dir: str
    module: str
    go_version: str
    toolchain: str
    godebug: list[str]


class DebugDirective(BaseModel):
    file_path: str
    line: int
    setting: str


class AnalyzerInfo(BaseModel):
    language: str
    name: str
    version: str
    runtime: str


class ScanStats(BaseModel):
    files_scanned: int
    files_skipped: int
    dirs_skipped: int
    parse_errors: int
    findings_total: int
    findings_by_risk: dict[str, int]
    findings_by_purpose: dict[str, int]
    truncated: bool


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    tool: str = "kyberlift"
    tool_version: str
    scan_id: str
    repository_id: str
    root: str
    started_at: datetime
    completed_at: datetime
    analyzers: list[AnalyzerInfo]
    modules: list[ModuleInfo]
    debug_directives: list[DebugDirective]
    stats: ScanStats
    skipped_files: list[SkippedPath]
    skipped_dirs: list[SkippedPath]
    parse_errors: list[ParseErrorRecord]
    findings: list[Finding]
    coverage_notice: str = COVERAGE_NOTICE
