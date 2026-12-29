"""Scan orchestration: run language analyzers and normalise their output."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kyberlift import __version__
from kyberlift.scanner.go_analyzer import run_go_analyzer
from kyberlift.scanner.java_analyzer import run_java_analyzer
from kyberlift.scanner.policy import ModuleContext, classify
from kyberlift.scanner.python_analyzer import run_python_analyzer
from kyberlift.schema import (
    AnalyzerInfo,
    Confidence,
    CryptographicPurpose,
    DebugDirective,
    DetectionKind,
    Finding,
    ModuleInfo,
    ParseErrorRecord,
    ScanResult,
    ScanStats,
    SkippedPath,
    SourceEvidence,
)


class ScanInputError(ValueError):
    """The scan target is missing, not a directory or not readable."""


_WS = re.compile(r"\s+")
_MLKEM_OFF = re.compile(r"\btlsmlkem=0\b")


def default_repository_id(root: Path) -> str:
    return "local-" + hashlib.sha256(str(root).encode()).hexdigest()[:12]


def _fingerprint(raw: dict[str, Any], occurrence: int) -> str:
    """Stable across scans and across pure line shifts.

    Built from the rule, the repository-relative path, the resolved symbol and
    the whitespace-normalised evidence text, plus an occurrence counter so two
    identical statements in one file stay distinct.
    """
    parts = [raw["rule_id"], raw["file_path"], raw["symbol"], _WS.sub(" ", raw["snippet"]).strip(), str(occurrence)]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def _module_for(file_path: str, modules: list[ModuleInfo]) -> ModuleInfo | None:
    best: ModuleInfo | None = None
    for m in modules:
        prefix = "" if m.dir == "." else m.dir + "/"
        if file_path.startswith(prefix) and (best is None or len(m.dir) > len(best.dir) or best.dir == "."):
            best = m
    return best


def _module_context(file_path: str, modules: list[ModuleInfo], directives: list[DebugDirective]) -> ModuleContext:
    mod = _module_for(file_path, modules)
    disabled: str | None = None
    if mod is not None and any(_MLKEM_OFF.search(g) for g in mod.godebug):
        disabled = f"a godebug tlsmlkem=0 line in {mod.go_mod_path}"
    if disabled is None:
        prefix = "" if mod is None or mod.dir == "." else mod.dir + "/"
        for d in directives:
            if d.file_path.startswith(prefix) and _MLKEM_OFF.search(d.setting):
                disabled = f"a //go:debug tlsmlkem=0 directive at {d.file_path}:{d.line}"
                break
    return ModuleContext(go_version=mod.go_version if mod and mod.go_version else None, mlkem_disabled_by=disabled)


def _merge_skipped_dirs(results: list[tuple[str, dict[str, Any]]]) -> list[dict[str, str]]:
    """One entry per skipped directory, saying which analyzers skipped it.

    Every analyzer walks the same tree but by its own language's rules: the Go analyzer ignores
    directories that start with "_" as the Go tool does, while Python still scans a package named
    _internal. Listing such a directory as simply "ignored" would tell the reader it was never read.
    """
    by_path: dict[str, tuple[str, list[str]]] = {}
    for label, result in results:
        for entry in result["skipped_dirs"]:
            by_path.setdefault(entry["path"], (entry["reason"], []))[1].append(label)
    merged = []
    for path, (reason, who) in sorted(by_path.items()):
        if len(who) < len(results):
            analyzers = f"{' and '.join(who)} analyzer{'s' if len(who) > 1 else ''}"
            reason = f"{reason} by the {analyzers} only; other languages were scanned there"
        merged.append({"path": path, "reason": reason})
    return merged


def scan_path(
    path: str | os.PathLike[str],
    *,
    repository_id: str | None = None,
    max_file_size: int = 1_048_576,
    max_files: int = 20_000,
) -> ScanResult:
    root = Path(path).expanduser()
    if not root.exists():
        raise ScanInputError(f"Path does not exist: {root}")
    if not root.is_dir():
        raise ScanInputError(f"Path is not a directory: {root}")
    if not os.access(root, os.R_OK | os.X_OK):
        raise ScanInputError(f"Directory is not readable: {root}")
    root = root.resolve()
    started = datetime.now(UTC)
    scan_id = str(uuid.uuid4())
    repo_id = repository_id or default_repository_id(root)

    raw = run_go_analyzer(root, max_file_size=max_file_size, max_files=max_files)
    # Detection-only analyzers. Each walks the same tree with the same limits.
    others = [
        run_python_analyzer(root, max_file_size=max_file_size, max_files=max_files),
        run_java_analyzer(root, max_file_size=max_file_size, max_files=max_files),
    ]
    raw_findings = sorted(
        [*raw["findings"], *(f for o in others for f in o["findings"])],
        key=lambda r: (r["file_path"], r["start_line"], r["start_column"]),
    )
    skipped_files = [*raw["skipped_files"], *(x for o in others for x in o["skipped_files"])]
    skipped_dirs = _merge_skipped_dirs([("Go", raw), ("Python", others[0]), ("Java", others[1])])
    parse_errors = [*raw["parse_errors"], *(x for o in others for x in o["parse_errors"])]
    modules = [ModuleInfo(**m) for m in raw["modules"]]
    directives = [DebugDirective(**d) for d in raw["debug_directives"]]

    findings: list[Finding] = []
    seen: Counter[tuple[str, str, str, str]] = Counter()
    for rf in raw_findings:
        key = (rf["rule_id"], rf["file_path"], rf["symbol"], _WS.sub(" ", rf["snippet"]).strip())
        fp = _fingerprint(rf, seen[key])
        seen[key] += 1
        attrs = rf.get("attributes") or {}
        ctx = _module_context(rf["file_path"], modules, directives)
        if rf["rule_id"] == "go-tls-default-groups":
            attrs = {**attrs, "module_go_version": ctx.go_version}
        cls = classify(rf["rule_id"], attrs, ctx)
        findings.append(
            Finding(
                finding_id="KLF-" + fp[:16],
                fingerprint=fp,
                repository_id=repo_id,
                scan_id=scan_id,
                language=rf.get("language", raw["language"]),
                file_path=rf["file_path"],
                start_line=rf["start_line"],
                end_line=rf["end_line"],
                algorithm=rf["algorithm"],
                cryptographic_purpose=CryptographicPurpose(rf["cryptographic_purpose"]),
                library=rf["library"],
                source_evidence=SourceEvidence(
                    rule_id=rf["rule_id"],
                    detection_kind=DetectionKind(rf["detection_kind"]),
                    evidence_type=rf["evidence_type"],
                    symbol=rf["symbol"],
                    operation=rf.get("operation") or None,
                    snippet=rf["snippet"],
                    start_column=rf["start_column"],
                    in_test_file=rf["in_test_file"],
                    attributes=attrs,
                    assumptions=rf.get("assumptions") or [],
                ),
                quantum_relevance=cls.quantum_relevance,
                risk_level=cls.risk_level,
                risk_rationale=cls.risk_rationale,
                confidence=Confidence(rf["confidence"]),
                explanation=cls.explanation,
                recommended_next_step=cls.recommended_next_step,
                migration_status=cls.migration_status,
            )
        )

    stats = ScanStats(
        files_scanned=raw["files_scanned"] + sum(o["files_scanned"] for o in others),
        files_skipped=len(skipped_files),
        dirs_skipped=len(skipped_dirs),
        parse_errors=len(parse_errors),
        findings_total=len(findings),
        findings_by_risk=dict(sorted(Counter(f.risk_level.value for f in findings).items())),
        findings_by_purpose=dict(sorted(Counter(f.cryptographic_purpose.value for f in findings).items())),
        truncated=raw["truncated"] or any(o["truncated"] for o in others),
    )
    return ScanResult(
        tool_version=__version__,
        scan_id=scan_id,
        repository_id=repo_id,
        root=str(root),
        started_at=started,
        completed_at=datetime.now(UTC),
        analyzers=[
            AnalyzerInfo(
                language="go", name=raw["analyzer"], version=raw["analyzer_version"], runtime=raw["analyzer_runtime"]
            ),
            *(
                AnalyzerInfo(
                    language=o["language"],
                    name=o["analyzer"],
                    version=o["analyzer_version"],
                    runtime=o["analyzer_runtime"],
                )
                for o in others
            ),
        ],
        modules=modules,
        debug_directives=directives,
        stats=stats,
        skipped_files=[SkippedPath(**s) for s in skipped_files],
        skipped_dirs=[SkippedPath(**s) for s in skipped_dirs],
        parse_errors=[ParseErrorRecord(**p) for p in parse_errors],
        findings=findings,
    )
