"""Deterministic patch engine.

The engine never writes to the scanned repository. It

1. scans the repository and rebuilds the plan, so preconditions are evaluated
   on the source as it is now, never taken from an old plan;
2. requires approval of exactly that plan (unless only a preview is asked for);
3. copies the source into an isolated workspace and re-checks the selected
   plan items there;
4. applies the recipe's single transformation to the planned files only;
5. checks scope, change boundaries, syntax, formatting, the recipe's
   post-condition, idempotency and that the diff and its reverse apply;
6. returns the unified diff, the rollback diff and, where possible, generated
   regression tests (kept separate from the source diff).

Nothing here compiles or runs the patched code. That is the verifier's job.
"""

from __future__ import annotations

import difflib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel

from kyberlift import __version__
from kyberlift.migration_planner import PlanItem, build_plan
from kyberlift.patch_engine import testgen
from kyberlift.patch_engine.diffing import DiffError, count_changes, split_lines, unified_diff
from kyberlift.patch_engine.gitinfo import head_commit
from kyberlift.patch_engine.workspace import (
    DEFAULT_MAX_BYTES,
    OmittedPath,
    Workspace,
    WorkspaceError,
    sha256_bytes,
    tree_digest,
    tree_sha256,
)
from kyberlift.recipe_engine import Recipe, load_recipes
from kyberlift.risk_engine import RiskContext
from kyberlift.scanner import ScanInputError, scan_path
from kyberlift.scanner.go_analyzer import AnalyzerError, run_go_check_format, run_go_rewrite_tls_groups
from kyberlift.scanner.policy import parse_go_version
from kyberlift.scanner.service import _module_for
from kyberlift.schema import Finding, MigrationStatus, QuantumRelevance, RiskLevel, ScanResult

# A three-part version: Go 1.21.0-1.21.10 and 1.22.0-1.22.3 try to download a toolchain literally
# named after a two-part go line ("go1.24") and fail. See docs/architecture-decisions.md, ADR-013.
TARGET_GO_LINE = "1.24.0"
KIND_TLS = "go-tls-add-hybrid-group"
KIND_GO_MOD = "go-mod-raise-go-line"
_WS = re.compile(r"[ \t\r\n]+")
_GO_DIRECTIVE = re.compile(r"^(?P<lead>[ \t]*go[ \t]+)(?P<version>[^\s/]+)(?P<rest>[ \t]*(?://[^\r\n]*)?\r?)$")
_MAX_OMITTED_LISTED = 50

NOTICE_PREVIEW = (
    "Preview only. Nothing was written and the repository is unchanged. The proposed change has not been "
    "compiled, tested or verified."
)
NOTICE_PREPARED = (
    "This patch is a proposal. It has not been compiled, tested or verified, and it has not been applied to the "
    "repository. Applying it is a separate step that needs its own approval."
)


class PatchError(RuntimeError):
    """The patch could not be produced safely; nothing is returned."""


class PatchUsageError(PatchError):
    """The request names a recipe or finding that does not exist."""


class PatchNotApproved(PermissionError):
    """Patch files were requested without approving the plan for the current source."""


class CheckStatus(StrEnum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"


class PatchStatus(StrEnum):
    PREPARED = "PREPARED"  # a diff exists and every required engine check passed
    NO_CHANGES = "NO_CHANGES"  # no finding is ready for this recipe
    FAILED = "FAILED"  # an engine check failed; no diff is returned


class Check(BaseModel):
    name: str
    required: bool
    status: CheckStatus
    detail: str


class AppliedChange(BaseModel):
    finding_id: str
    finding_location: str  # file:line of the finding
    file_path: str  # file the change is made in
    algorithm: str
    risk_level: RiskLevel
    reason: str
    summary: str
    before: str
    after: str


class SkippedChange(BaseModel):
    finding_id: str
    file_path: str
    start_line: int
    state: str
    reasons: list[str]


class FileChange(BaseModel):
    path: str
    sha256_before: str
    sha256_after: str
    lines_added: int
    lines_removed: int
    realigned_lines: int  # whitespace-only changes made by gofmt next to the edit


class GeneratedCaseInfo(BaseModel):
    name: str
    purpose: str
    covers: str


class GeneratedTarget(BaseModel):
    name: str
    kind: str
    role: str
    finding_ids: list[str]
    cases: list[GeneratedCaseInfo]


class GeneratedTestFile(BaseModel):
    path: str
    package: str
    sha256: str
    replaces_existing: bool
    targets: list[GeneratedTarget]
    content: str


class SourceRevision(BaseModel):
    git_commit: str | None  # read from .git without running git; None when not a git checkout
    workspace_tree_sha256: str | None  # hash of the files copied into the isolated workspace
    workspace_files: int
    omitted_count: int
    omitted: list[OmittedPath]  # first entries only


class Approval(BaseModel):
    patch_generation_approved: bool
    approved_plan_id: str | None
    approved_at: datetime | None
    patch_application_approved: bool = False


class Patch(BaseModel):
    patch_id: str
    preview: bool
    status: PatchStatus
    state: MigrationStatus
    kyberlift_version: str
    created_at: datetime
    plan_id: str
    recipe_id: str
    recipe_version: str
    recipe_name: str
    repository_id: str
    root: str
    source: SourceRevision
    analyzer: str
    applied: list[AppliedChange]
    skipped: list[SkippedChange]
    files: list[FileChange]
    diff: str
    rollback_diff: str
    patch_sha256: str
    generated_tests: list[GeneratedTestFile]
    tests_diff: str
    tests_not_generated: list[str]
    checks: list[Check]
    standards: list[str]
    compatibility_warnings: list[str]
    verification_requirements: list[str]
    rollback_instructions: str
    limitations: list[str]
    approval: Approval
    original_repository_unchanged: bool
    notice: str


# ---------------------------------------------------------------------------
# transformations
# ---------------------------------------------------------------------------


@dataclass
class _Edit:
    path: str
    before: bytes
    after: bytes
    ranges: list[tuple[int, int]] = field(default_factory=list)  # 1-based line ranges that may change
    formatted: bool = False  # the file was in gofmt format, so gofmt was applied to the result


@dataclass
class _Outcome:
    edits: list[_Edit] = field(default_factory=list)
    applied: list[AppliedChange] = field(default_factory=list)
    skipped: list[SkippedChange] = field(default_factory=list)
    # finding id -> (original start line, start column, lines inserted, groups before, groups after)
    tls: dict[str, tuple[int, int, int, list[str], list[str]]] = field(default_factory=dict)


def raise_go_line(text: str) -> tuple[str, str | None, int]:
    """Set the go directive of a go.mod to TARGET_GO_LINE.

    Returns (new text, previous version or None when nothing changed, 1-based line).
    Only a top-level ``go`` line is touched; everything else is preserved byte for byte.
    """
    lines = split_lines(text)
    depth, hits = 0, []
    for n, line in enumerate(lines):
        code = line.split("//", 1)[0].strip()
        if depth == 0:
            m = _GO_DIRECTIVE.match(line.rstrip("\n"))
            if m:
                hits.append((n, m))
        if code.endswith("("):
            depth += 1
        elif code == ")" and depth > 0:
            depth -= 1
    if len(hits) != 1:
        raise PatchError(f"go.mod has {len(hits)} go directives; expected exactly one")
    n, m = hits[0]
    current = parse_go_version(m["version"])
    if current is None:
        raise PatchError(f"go.mod go directive {m['version']!r} is not a version")
    if current >= (1, 24):
        return text, None, n + 1
    ending = "\n" if lines[n].endswith("\n") else ""
    lines[n] = m["lead"] + TARGET_GO_LINE + m["rest"] + ending
    return "".join(lines), m["version"], n + 1


def _decode(data: bytes, rel: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PatchError(f"{rel} is not valid UTF-8; refusing to patch it") from exc


def _location(f: Finding) -> str:
    return f"{f.file_path}:{f.start_line}"


def _transform_tls(ws: Workspace, items: list[PlanItem], findings: dict[str, Finding]) -> _Outcome:
    out = _Outcome()
    by_file: dict[str, list[Finding]] = {}
    for item in items:
        f = findings[item.finding_id]
        by_file.setdefault(f.file_path, []).append(f)
    for rel in sorted(by_file):
        if not rel.endswith(".go") or rel.endswith("_test.go"):
            raise PatchError(f"Recipe transformation {KIND_TLS} may not edit {rel}")
        edit = _Edit(path=rel, before=ws.read(rel), after=b"")
        current = edit.before
        formatted_all = True
        # Later positions first, so an insertion never moves a location that is still to be patched.
        for f in sorted(by_file[rel], key=lambda x: (-x.start_line, -x.source_evidence.start_column)):
            ws.write(rel, current, allowed={rel})
            res = run_go_rewrite_tls_groups(ws.path / rel, f.start_line, f.source_evidence.start_column)
            if res["status"] != "changed":
                out.skipped.append(
                    SkippedChange(finding_id=f.finding_id, file_path=rel, start_line=f.start_line,
                                  state=str(res["status"]).upper(), reasons=[str(res["detail"])])
                )  # fmt: skip
                continue
            new = str(res["content"]).encode("utf-8")
            added = new.count(b"\n") - current.count(b"\n")
            current = new
            formatted_all = formatted_all and bool(res["formatted"])
            edit.ranges.append((int(res["target_start_line"]), int(res["target_end_line"])))
            before_groups, after_groups = list(res["groups_before"]), list(res["groups_after"])
            out.tls[f.finding_id] = (f.start_line, f.source_evidence.start_column, added, before_groups, after_groups)
            out.applied.append(
                AppliedChange(
                    finding_id=f.finding_id,
                    finding_location=_location(f),
                    file_path=rel,
                    algorithm=f.algorithm,
                    risk_level=f.risk_level,
                    reason=f.risk_rationale,
                    summary=str(res["detail"]),
                    before="CurvePreferences: " + ", ".join(before_groups),
                    after="CurvePreferences: " + ", ".join(after_groups),
                )  # fmt: skip
            )
        if edit.ranges:
            edit.after, edit.formatted = current, formatted_all
            ws.write(rel, current, allowed={rel})
            out.edits.append(edit)
        else:
            ws.write(rel, edit.before, allowed={rel})
    out.applied.sort(key=lambda a: a.finding_location)
    return out


def _transform_go_mod(ws: Workspace, items: list[PlanItem], findings: dict[str, Finding]) -> _Outcome:
    out = _Outcome()
    edits: dict[str, _Edit] = {}
    previous: dict[str, str] = {}
    for item in sorted(items, key=lambda i: (i.file_path, i.start_line)):
        f = findings[item.finding_id]
        if len(item.affected_files) != 1 or Path(item.affected_files[0]).name != "go.mod":
            raise PatchError(
                f"Recipe transformation {KIND_GO_MOD} may only edit go.mod (plan lists {item.affected_files})"
            )
        rel = item.affected_files[0]
        if rel not in edits:
            before = ws.read(rel)
            text, old, line = raise_go_line(_decode(before, rel))
            if old is None:
                out.skipped.append(
                    SkippedChange(finding_id=f.finding_id, file_path=rel, start_line=f.start_line, state="UNCHANGED",
                                  reasons=["the go directive is already 1.24 or newer"])
                )  # fmt: skip
                continue
            after = text.encode("utf-8")
            ws.write(rel, after, allowed={rel})
            edits[rel] = _Edit(path=rel, before=before, after=after, ranges=[(line, line)])
            previous[rel] = old
        out.applied.append(
            AppliedChange(
                finding_id=f.finding_id,
                finding_location=_location(f),
                file_path=rel,
                algorithm=f.algorithm,
                risk_level=f.risk_level,
                reason=f.risk_rationale,
                summary=f"go directive raised to {TARGET_GO_LINE}; no Go source file is modified",
                before=f"go {previous[rel]}",
                after=f"go {TARGET_GO_LINE}",
            )  # fmt: skip
        )
    out.edits = [edits[k] for k in sorted(edits)]
    return out


_TRANSFORMS = {KIND_TLS: _transform_tls, KIND_GO_MOD: _transform_go_mod}


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------


def _norm(line: str) -> str:
    return _WS.sub("", line)


def boundary_violations(before: str, after: str, ranges: list[tuple[int, int]]) -> tuple[list[str], int]:
    """Compare two texts ignoring whitespace.

    Returns (violations, realigned): content changes outside the 1-based line
    ``ranges`` are violations; lines that differ in whitespace only are counted
    as realigned (what gofmt does to neighbouring lines to keep columns aligned).
    """
    a, b = split_lines(before), split_lines(after)
    matcher = difflib.SequenceMatcher(None, [_norm(x) for x in a], [_norm(x) for x in b], autojunk=False)
    violations: list[str] = []
    realigned = 0
    for tag, i1, i2, j1, _j2 in matcher.get_opcodes():
        if tag == "equal":
            realigned += sum(1 for k in range(i2 - i1) if a[i1 + k] != b[j1 + k])
            continue
        last = i1 if tag == "insert" else i2 - 1  # 0-based last original line involved
        if not any(start - 1 <= i1 and last <= end - 1 for start, end in ranges):
            shown = f"line {i1 + 1}" if i2 - i1 <= 1 else f"lines {i1 + 1}-{i2}"
            violations.append(f"{shown} changed outside the lines the recipe may edit")
    return violations, realigned


def _identity(f: Finding) -> tuple[str, str, str, str]:
    ev = f.source_evidence
    return (ev.rule_id, f.file_path, ev.symbol, _WS.sub(" ", ev.snippet).strip())


def _postcondition(kind: str, out: _Outcome, scan1: ScanResult, scan2: ScanResult) -> list[str]:
    problems: list[str] = []
    ids = {a.finding_id for a in out.applied}
    before = {f.finding_id: f for f in scan1.findings}
    new_errors = {p.file_path for p in scan2.parse_errors} - {p.file_path for p in scan1.parse_errors}
    if new_errors:
        problems.append(f"new parse errors in {', '.join(sorted(new_errors))}")
    if kind == KIND_TLS:
        produced: list[Finding] = []
        for fid, (line, column, _added, groups_before, _after) in out.tls.items():
            f = before[fid]
            # Lines inserted for targets earlier in the same file move this one down.
            shift = sum(
                a for o, (ln, _c, a, _b, _g) in out.tls.items() if before[o].file_path == f.file_path and ln < line
            )
            match = [
                g
                for g in scan2.findings
                if g.file_path == f.file_path
                and g.start_line == line + shift
                and g.source_evidence.start_column == column
                and g.source_evidence.rule_id == "go-tls-explicit-pq-groups"
            ]
            want = [testgen.HYBRID, *groups_before]
            if len(match) != 1 or match[0].source_evidence.attributes.get("curve_preferences") != want:
                problems.append(f"{_location(f)} does not list {', '.join(want)} after the change")
            else:
                produced.append(match[0])
        rest1 = sorted(_identity(f) for f in scan1.findings if f.finding_id not in ids)
        rest2 = sorted(_identity(f) for f in scan2.findings if all(f is not p for p in produced))
        if rest1 != rest2:
            problems.append("findings other than the targeted ones differ after the change")
    else:
        after = {f.finding_id: f for f in scan2.findings}
        if sorted(before) != sorted(after):
            problems.append("the set of findings differs after the change")
        for fid in ids:
            g = after.get(fid)
            if g is None or g.quantum_relevance is not QuantumRelevance.HYBRID_POST_QUANTUM:
                problems.append(f"{_location(before[fid])} is not rated as offering the hybrid group after the change")
            mod = _module_for(before[fid].file_path, scan2.modules)
            if mod is None or mod.go_version != TARGET_GO_LINE:
                problems.append(f"go.mod for {before[fid].file_path} does not declare go {TARGET_GO_LINE}")
    return problems


def _idempotent(kind: str, ws: Workspace, out: _Outcome, findings: dict[str, Finding]) -> list[str]:
    """Run the transformation again on the patched copy; it must find nothing left to do."""
    problems: list[str] = []
    if kind == KIND_TLS:
        for fid, (line, column, _added, _before, _after) in out.tls.items():
            f = findings[fid]
            shift = sum(
                a for o, (ln, _c, a, _b, _g) in out.tls.items() if findings[o].file_path == f.file_path and ln < line
            )
            res = run_go_rewrite_tls_groups(ws.path / f.file_path, line + shift, column)
            if res["status"] != "unchanged":
                problems.append(f"{_location(f)}: a second run reports {res['status']} ({res['detail']})")
    else:
        for edit in out.edits:
            text, old, _line = raise_go_line(_decode(ws.read(edit.path), edit.path))
            if old is not None or text.encode("utf-8") != edit.after:
                problems.append(f"{edit.path}: a second run would change the go directive again")
    return problems


def _git_env(scratch: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_CEILING_DIRECTORIES=str(scratch))
    return env


def _diff_applies(scratch: Path, files: dict[str, tuple[bytes | None, bytes]], diff: str, rollback: str) -> Check:
    """Apply the diff to the original files and the rollback diff to the patched files; compare bytes."""
    name = "diff-applies"
    git = shutil.which("git")
    if git is None:
        return Check(name=name, required=False, status=CheckStatus.NOT_RUN, detail="git not found on PATH.")
    area = scratch / f"apply-{len(list(scratch.iterdir()))}"
    problems: list[str] = []
    for label, text, reverse in (("diff", diff, False), ("rollback diff", rollback, True)):
        base = area / ("patched" if reverse else "original")
        for rel, (old, new) in files.items():
            start = new if reverse else old
            if start is not None:
                (base / rel).parent.mkdir(parents=True, exist_ok=True)
                (base / rel).write_bytes(start)
        base.mkdir(parents=True, exist_ok=True)
        patch_file = area / ("rollback.diff" if reverse else "patch.diff")
        patch_file.write_bytes(text.encode("utf-8"))
        proc = subprocess.run(  # noqa: S603 - fixed argv, private directory without a repository
            [git, "apply", "--whitespace=nowarn", str(patch_file)],
            cwd=base, capture_output=True, text=True, timeout=120, check=False, env=_git_env(scratch),
        )  # fmt: skip
        if proc.returncode != 0:
            problems.append(f"git apply rejected the {label}: {proc.stderr.strip()[:300]}")
            continue
        for rel, (old, new) in files.items():
            want = old if reverse else new
            got = (base / rel).read_bytes() if (base / rel).is_file() else None
            if got != want:
                problems.append(f"applying the {label} does not reproduce {rel} exactly")
    if problems:
        return Check(name=name, required=True, status=CheckStatus.FAILED, detail=" ".join(problems))
    return Check(
        name=name, required=True, status=CheckStatus.PASSED,
        detail="'git apply' turns the original files into the patched files, and the rollback diff restores "
        "them byte for byte.",
    )  # fmt: skip


def _generate_tests(
    recipe: Recipe, ws: Workspace, out: _Outcome, findings: dict[str, Finding]
) -> tuple[list[GeneratedTestFile], list[str], Check | None]:
    reasons: list[str] = []
    per_dir: dict[str, dict[str, testgen.TestTarget]] = {}
    packages: dict[str, str] = {}
    dropped: set[tuple[str, str]] = set()
    listed = recipe.transformation.kind == KIND_TLS
    for a in out.applied:
        f = findings[a.finding_id]
        groups = out.tls[a.finding_id][3] if listed else []
        target, reason = testgen.target_for(f, hybrid_listed=listed, groups_before=groups)
        if target is None:
            reasons.append(f"{_location(f)}: {reason}")
            continue
        directory = Path(f.file_path).parent.as_posix()
        package = str(f.source_evidence.attributes.get("package_name", ""))
        if packages.setdefault(directory, package) != package:
            reasons.append(f"{_location(f)}: the directory contains more than one package")
            continue
        known = per_dir.setdefault(directory, {})
        if (directory, target.name) in dropped:
            reasons.append(f"{_location(f)}: {target.name} contains more than one patched configuration")
        elif target.name in known and listed:
            # Two patched lists in one function: the expected list is ambiguous, so test neither.
            first = known.pop(target.name)
            dropped.add((directory, target.name))
            for fid in [*first.finding_ids, f.finding_id]:
                reasons.append(
                    f"{_location(findings[fid])}: {target.name} contains more than one patched configuration"
                )
        elif target.name in known:
            known[target.name].finding_ids.append(f.finding_id)
        else:
            known[target.name] = target
    files: list[GeneratedTestFile] = []
    for directory in sorted(per_dir):
        targets = list(per_dir[directory].values())
        if not targets:
            continue
        rel = testgen.TEST_FILE_NAME if directory == "." else f"{directory}/{testgen.TEST_FILE_NAME}"
        existing = (ws.path / rel).is_file()
        if existing and not _decode(ws.read(rel), rel).startswith(testgen.GENERATED_MARKER):
            reasons.append(f"{rel} exists and was not generated by Kyberlift; it is left untouched")
            continue
        try:
            content = testgen.render_test_file(packages[directory], recipe.recipe_id, recipe.version, targets)
        except ValueError as exc:
            reasons.append(f"{rel}: {exc}")
            continue
        probe = ws.scratch / "generated_test.go"
        probe.write_text(content, encoding="utf-8")
        fmt = run_go_check_format(probe)
        if not (fmt.get("parses") and fmt.get("formatted")):
            return [], reasons, Check(
                name="generated-tests", required=True, status=CheckStatus.FAILED,
                detail=f"Generated test for {rel} is not valid, formatted Go: {fmt.get('detail')}",
            )  # fmt: skip
        files.append(
            GeneratedTestFile(
                path=rel,
                package=packages[directory],
                sha256=sha256_bytes(content.encode("utf-8")),
                replaces_existing=existing,
                content=content,
                targets=[
                    GeneratedTarget(
                        name=t.name,
                        kind=t.kind,
                        role="server" if t.as_server else "client",
                        finding_ids=sorted(t.finding_ids),
                        cases=[GeneratedCaseInfo(name=c.name, purpose=c.purpose, covers=c.covers) for c in t.cases],
                    )
                    for t in sorted(targets, key=lambda t: t.name)
                ],
            )  # fmt: skip
        )
    if not files:
        return [], reasons, None
    count = sum(len(t.cases) for g in files for t in g.targets)
    return files, reasons, Check(
        name="generated-tests", required=True, status=CheckStatus.PASSED,
        detail=f"{count} regression test(s) in {len(files)} file(s) parse and are in gofmt format. They were not run.",
    )  # fmt: skip


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------


@dataclass
class _Result:
    out: _Outcome = field(default_factory=_Outcome)
    checks: list[Check] = field(default_factory=list)
    files: list[FileChange] = field(default_factory=list)
    diff: str = ""
    rollback: str = ""
    tests: list[GeneratedTestFile] = field(default_factory=list)
    tests_diff: str = ""
    no_tests: list[str] = field(default_factory=list)
    tree: str | None = None
    workspace_files: int = 0
    omitted: list[OmittedPath] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return any(c.status is CheckStatus.FAILED for c in self.checks) or any(
            c.required and c.status is not CheckStatus.PASSED for c in self.checks
        )


def _in_workspace(
    recipe: Recipe,
    ws: Workspace,
    ready: list[PlanItem],
    scan0: ScanResult,
    ctx: RiskContext | None,
    include_tests: bool,
) -> _Result:
    r = _Result(workspace_files=ws.files, omitted=ws.omitted)
    kind = recipe.transformation.kind
    digest0 = ws.digest()
    r.tree = tree_sha256(digest0)

    def check(name: str, problems: list[str], ok: str, *, required: bool = True) -> bool:
        status = CheckStatus.FAILED if problems else CheckStatus.PASSED
        r.checks.append(Check(name=name, required=required, status=status, detail=" ".join(problems) or ok))
        return not problems

    # 1. Preconditions again, on the isolated copy.
    scan1 = scan_path(ws.path, repository_id=scan0.repository_id)
    ready1 = {
        i.finding_id
        for i in build_plan(scan1, ctx).items
        if i.recipe_id == recipe.recipe_id and i.state is MigrationStatus.READY_FOR_REVIEW
    }
    missing = [f"{i.file_path}:{i.start_line}" for i in ready if i.finding_id not in ready1]
    if not check(
        "preconditions",
        [f"not ready in the isolated copy: {', '.join(missing)}"] if missing else [],
        f"All {len(recipe.preconditions)} preconditions hold for {len(ready)} finding(s), "
        "re-evaluated on the isolated copy.",
    ):
        return r
    findings = {f.finding_id: f for f in scan1.findings}

    # 2. The transformation, and nothing else.
    try:
        r.out = _TRANSFORMS[kind](ws, ready, findings)
    except (AnalyzerError, WorkspaceError, PatchError) as exc:
        check("transformation", [str(exc)], "")
        return r
    if not r.out.applied:
        return r
    check("transformation", [], f"{recipe.transformation.summary} Applied for {len(r.out.applied)} finding(s).")

    # 3. Scope: exactly the planned files changed.
    digest1 = ws.digest()
    changed = {p for p in digest0.keys() | digest1.keys() if digest0.get(p) != digest1.get(p)}
    planned = {p for i in ready for p in i.affected_files}
    edited = {e.path for e in r.out.edits}
    problems = [f"unexpected change to {p}" for p in sorted(changed - planned)]
    problems += [f"{p} was expected to change but did not" for p in sorted(edited - changed)]
    check("scope", problems, f"Only planned files changed: {', '.join(sorted(changed))}.")

    # 4. Boundaries: inside each file, only the recipe's target lines changed.
    problems, texts = [], {}
    for e in r.out.edits:
        before, after = _decode(e.before, e.path), _decode(e.after, e.path)
        texts[e.path] = (before, after)
        violations, realigned = boundary_violations(before, after, e.ranges)
        problems += [f"{e.path}: {v}" for v in violations]
        if realigned and not e.formatted:
            problems.append(
                f"{e.path}: {realigned} line(s) changed in whitespace although the file was not reformatted"
            )
        added, removed = count_changes(before, after)
        r.files.append(
            FileChange(path=e.path, sha256_before=sha256_bytes(e.before), sha256_after=sha256_bytes(e.after),
                       lines_added=added, lines_removed=removed, realigned_lines=realigned)
        )  # fmt: skip
    realigned_total = sum(f.realigned_lines for f in r.files)
    check(
        "boundaries",
        problems,
        "Every content change lies inside the lines of the targeted configuration"
        + (f"; gofmt re-aligned {realigned_total} neighbouring line(s) (whitespace only)." if realigned_total else "."),
    )

    # 5. Syntax and formatting of what was written.
    scan2 = scan_path(ws.path, repository_id=scan0.repository_id)
    problems, notes = [], []
    for e in r.out.edits:
        if e.path.endswith(".go"):
            fmt = run_go_check_format(ws.path / e.path)
            if not fmt.get("parses"):
                problems.append(f"{e.path} does not parse: {fmt.get('detail')}")
            elif e.formatted and not fmt.get("formatted"):
                problems.append(f"{e.path} was in gofmt format before the change and is not afterwards")
            elif not e.formatted:
                notes.append(f"{e.path} was not in gofmt format before the change, so it was not reformatted")
    check("syntax-and-format", problems, " ".join(["Changed Go files parse and keep gofmt format.", *notes])
          if kind == KIND_TLS else "go.mod is read back with the new go directive (see post-condition).")  # fmt: skip
    if kind == KIND_GO_MOD:
        r.checks.append(_go_mod_syntax(ws, r.out.edits))

    # 6. Post-condition: the scanner now sees what the recipe promises, and nothing else moved.
    check("post-condition", _postcondition(kind, r.out, scan1, scan2),
          "A fresh scan of the patched copy shows the targeted configuration(s) offering the hybrid group and "
          "every other finding unchanged.")  # fmt: skip

    # 7. Idempotency.
    try:
        problems = _idempotent(kind, ws, r.out, findings)
    except (AnalyzerError, WorkspaceError, PatchError) as exc:
        problems = [str(exc)]
    check("idempotency", problems, "Running the transformation again on the patched copy changes nothing.")

    # 8. The diff itself.
    try:
        r.diff = "".join(unified_diff(p, *texts[p]) for p in sorted(texts))
        r.rollback = "".join(unified_diff(p, texts[p][1], texts[p][0]) for p in sorted(texts))
    except DiffError as exc:
        check("diff-applies", [str(exc)], "")
        return r
    r.checks.append(_diff_applies(ws.scratch, {e.path: (e.before, e.after) for e in r.out.edits}, r.diff, r.rollback))

    # 9. Regression tests (separate from the source diff; never written into the copy that was checked).
    if include_tests and not r.failed:
        r.tests, r.no_tests, generated = _generate_tests(recipe, ws, r.out, findings)
        if generated is not None:
            r.checks.append(generated)
        pairs: dict[str, tuple[bytes | None, bytes]] = {}
        for g in r.tests:
            old = ws.read(g.path) if g.replaces_existing else None
            r.tests_diff += unified_diff(g.path, None if old is None else _decode(old, g.path), g.content)
            pairs[g.path] = (old, g.content.encode("utf-8"))
        if r.tests_diff:
            reverse = "".join(
                unified_diff(p, new.decode("utf-8"), None if old is None else old.decode("utf-8"))
                for p, (old, new) in sorted(pairs.items())
            )
            applies = _diff_applies(ws.scratch, pairs, r.tests_diff, reverse)
            if applies.status is CheckStatus.FAILED:
                r.checks.append(applies.model_copy(update={"name": "tests-diff-applies"}))
    elif not include_tests:
        r.no_tests = ["test generation was turned off for this run"]
    return r


def _go_mod_syntax(ws: Workspace, edits: list[_Edit]) -> Check:
    """Optional cross-check with the Go command itself (reads go.mod only; no network, no build)."""
    name = "go-mod-syntax"
    go = shutil.which("go")
    if go is None:
        return Check(name=name, required=False, status=CheckStatus.NOT_RUN, detail="go not found on PATH.")
    env = {**os.environ, "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOPROXY": "off"}
    problems, too_old = [], False
    for e in edits:
        proc = subprocess.run(  # noqa: S603 - fixed argv
            [go, "mod", "edit", "-json"], cwd=(ws.path / e.path).parent, capture_output=True, text=True,
            timeout=60, check=False, env=env,
        )  # fmt: skip
        if proc.returncode != 0:
            too_old = too_old or "requires go" in proc.stderr
            problems.append(f"{e.path}: {proc.stderr.strip()[:200]}")
    if problems and too_old:
        detail = "The local Go toolchain is older than the new go directive: " + " ".join(problems)
        return Check(name=name, required=False, status=CheckStatus.NOT_RUN, detail=detail)
    if problems:
        return Check(name=name, required=True, status=CheckStatus.FAILED, detail=" ".join(problems))
    return Check(
        name=name, required=False, status=CheckStatus.PASSED, detail="'go mod edit -json' reads the patched go.mod."
    )


def generate_patch(
    root: str | os.PathLike[str],
    recipe_id: str,
    *,
    approved_plan_id: str | None = None,
    preview: bool = False,
    finding_ids: list[str] | None = None,
    include_tests: bool = True,
    ctx: RiskContext | None = None,
    max_workspace_bytes: int = DEFAULT_MAX_BYTES,
) -> Patch:
    """Produce a patch for every READY_FOR_REVIEW plan item of ``recipe_id``.

    ``preview=True`` needs no approval and is for display only. Otherwise
    ``approved_plan_id`` must equal the id of the plan computed from the
    source *as it is now*: an approval given for an older state is void.
    """
    recipes = load_recipes()
    if recipe_id not in recipes:
        raise PatchUsageError(f"Unknown recipe {recipe_id!r}. Available: {', '.join(recipes)}")
    recipe = recipes[recipe_id]
    if recipe.transformation.kind not in _TRANSFORMS:
        raise PatchError(f"Recipe {recipe_id} has no implemented transformation ({recipe.transformation.kind})")
    source = Path(root).expanduser()
    if not source.is_dir():
        raise ScanInputError(f"Path is not a directory: {source}")
    source = source.resolve()
    digest_before = tree_digest(source)

    scan = scan_path(source)
    plan = build_plan(scan, ctx)
    if not preview and approved_plan_id != plan.plan_id:
        raise PatchNotApproved(
            f"Patch generation is not approved for the current plan {plan.plan_id}. Review it with "
            f"'kyberlift plan' and pass --approve-plan {plan.plan_id}."
            + (
                f" (The id supplied, {approved_plan_id}, belongs to a different state of the source.)"
                if approved_plan_id
                else ""
            )
        )
    for_recipe = [i for i in plan.items if i.recipe_id == recipe_id]
    unknown = sorted(set(finding_ids or []) - {i.finding_id for i in for_recipe})
    if unknown:
        raise PatchUsageError(f"No plan item of recipe {recipe_id} for finding(s): {', '.join(unknown)}")
    candidates = [i for i in for_recipe if not finding_ids or i.finding_id in finding_ids]
    ready = [i for i in candidates if i.state is MigrationStatus.READY_FOR_REVIEW]
    skipped = [
        SkippedChange(finding_id=i.finding_id, file_path=i.file_path, start_line=i.start_line, state=i.state.value,
                      reasons=i.blocking_reasons)
        for i in candidates
        if i.state is not MigrationStatus.READY_FOR_REVIEW
    ]  # fmt: skip

    r = _Result()
    if ready:
        try:
            with Workspace.create(source, max_bytes=max_workspace_bytes) as ws:
                r = _in_workspace(recipe, ws, ready, scan, ctx, include_tests)
        except WorkspaceError as exc:
            raise PatchError(str(exc)) from exc

    unchanged = tree_digest(source) == digest_before
    if not unchanged:
        raise PatchError("The source changed while the patch was being prepared; nothing is returned. Run again.")
    if r.failed:
        status = PatchStatus.FAILED
    elif r.out.applied:
        status = PatchStatus.PREPARED
    else:
        status = PatchStatus.NO_CHANGES
    keep = status is PatchStatus.PREPARED  # never hand out a diff that failed a check
    diff = r.diff if keep else ""
    approved = not preview and status is PatchStatus.PREPARED
    return Patch(
        patch_id="KLX-" + sha256_bytes((plan.plan_id + recipe_id + diff).encode())[:16],
        preview=preview,
        status=status,
        state=MigrationStatus.PATCH_PREPARED if approved else MigrationStatus.READY_FOR_REVIEW,
        kyberlift_version=__version__,
        created_at=datetime.now(UTC),
        plan_id=plan.plan_id,
        recipe_id=recipe.recipe_id,
        recipe_version=recipe.version,
        recipe_name=recipe.name,
        repository_id=scan.repository_id,
        root=str(source),
        source=SourceRevision(
            git_commit=head_commit(source),
            workspace_tree_sha256=r.tree,
            workspace_files=r.workspace_files,
            omitted_count=len(r.omitted),
            omitted=r.omitted[:_MAX_OMITTED_LISTED],
        ),
        analyzer="; ".join(f"{a.name} {a.version} ({a.runtime})" for a in scan.analyzers),
        applied=r.out.applied if keep else [],
        skipped=sorted([*skipped, *r.out.skipped], key=lambda s: (s.file_path, s.start_line)),
        files=r.files if keep else [],
        diff=diff,
        rollback_diff=r.rollback if keep else "",
        patch_sha256=sha256_bytes(diff.encode("utf-8")),
        generated_tests=r.tests if keep else [],
        tests_diff=r.tests_diff if keep else "",
        tests_not_generated=r.no_tests,
        checks=r.checks,
        standards=recipe.references,
        compatibility_warnings=recipe.compatibility_requirements,
        verification_requirements=recipe.verification_steps,
        rollback_instructions=recipe.rollback_instructions,
        limitations=recipe.limitations,
        approval=Approval(
            patch_generation_approved=approved,
            approved_plan_id=plan.plan_id if approved else None,
            approved_at=datetime.now(UTC) if approved else None,
        ),
        original_repository_unchanged=unchanged,
        notice=NOTICE_PREVIEW if preview else NOTICE_PREPARED,
    )


class ArtifactError(RuntimeError):
    pass


def write_artifacts(patch: Patch, out_dir: Path) -> list[str]:
    """Write patch.diff, rollback.diff, patch.json and generated tests into a new or empty directory."""
    if patch.preview or patch.status is not PatchStatus.PREPARED or not patch.approval.patch_generation_approved:
        raise ArtifactError("Only an approved, prepared patch can be written to disk.")
    out = out_dir.expanduser().resolve()
    root = Path(patch.root)
    if out == root or out.is_relative_to(root):
        raise ArtifactError("The output directory must be outside the repository, so the repository stays unchanged.")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise ArtifactError(f"The output directory must be new or empty: {out}")
    out.mkdir(parents=True, exist_ok=True)
    written = ["patch.diff", "rollback.diff", "patch.json"]
    (out / "patch.diff").write_bytes(patch.diff.encode("utf-8"))
    (out / "rollback.diff").write_bytes(patch.rollback_diff.encode("utf-8"))
    (out / "patch.json").write_text(patch.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if patch.tests_diff:
        (out / "tests.diff").write_bytes(patch.tests_diff.encode("utf-8"))
        written.append("tests.diff")
    for g in patch.generated_tests:
        dest = out / "generated_tests" / g.path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(g.content.encode("utf-8"))
        written.append(f"generated_tests/{g.path}")
    return written


def render_patch_text(p: Patch) -> str:
    title = "Kyberlift patch preview (dry run)" if p.preview else f"Kyberlift patch {p.patch_id}"
    out = [
        f"{title}  [{p.status.value}]",
        f"recipe      {p.recipe_id} v{p.recipe_version}  {p.recipe_name}",
        f"plan        {p.plan_id}",
        f"repository  {p.root}" + (f"  (git commit {p.source.git_commit[:12]})" if p.source.git_commit else ""),
        "",
    ]
    if p.status is PatchStatus.NO_CHANGES:
        out.append("No change is proposed: no finding is ready for this recipe.")
    if p.status is PatchStatus.FAILED:
        out.append("No patch is returned because an engine check failed (see checks below).")
    if p.applied:
        out.append(f"Proposed changes ({len(p.applied)} finding(s), {len(p.files)} file(s))")
    for a in p.applied:
        out += [
            f"  {a.file_path}   finding {a.finding_id} at {a.finding_location}  [{a.risk_level.value}]",
            f"    change  {a.summary}",
            f"    before  {a.before}",
            f"    after   {a.after}",
            f"    reason  {a.reason}",
        ]
    for f in p.files:
        note = f", {f.realigned_lines} re-aligned by gofmt" if f.realigned_lines else ""
        out.append(f"  {f.path}: +{f.lines_added} -{f.lines_removed} line(s){note}")
    if p.skipped:
        out += ["", f"Not changed ({len(p.skipped)})"]
        for s in p.skipped:
            out.append(f"  {s.file_path}:{s.start_line}  finding {s.finding_id}  [{s.state}]")
            out += [f"    - {reason}" for reason in s.reasons]
    if p.diff:
        out += ["", "----- proposed diff -----", p.diff.rstrip("\n"), "----- end of diff -----"]
    if p.checks:
        out += ["", "Engine checks (static; nothing was compiled or run)"]
        out += [f"  [{c.status.value}] {c.name}: {c.detail}" for c in p.checks]
    if p.generated_tests or p.tests_not_generated:
        out += ["", "Generated regression tests (not part of the diff above, not run)"]
        for g in p.generated_tests:
            out.append(
                f"  {g.path}" + ("  (replaces a file Kyberlift generated earlier)" if g.replaces_existing else "")
            )
            for t in g.targets:
                out.append(f"    {t.name} ({t.kind}, tested as TLS {t.role})")
                out += [f"      - {c.name}: {c.covers}" for c in t.cases]
        out += [f"  no test: {reason}" for reason in p.tests_not_generated]
    if p.applied:
        out += ["", "Relevant standards and documentation", *[f"  - {s}" for s in p.standards]]
        out += ["", "Compatibility warnings", *[f"  - {w}" for w in p.compatibility_warnings]]
        out += ["", "Verification required before this change can be called verified (not run by this command)"]
        out += [f"  - {v}" for v in p.verification_requirements]
        out += ["", "Limitations", *[f"  - {x}" for x in p.limitations]]
        out += ["", f"Rollback  {p.rollback_instructions}"]
    if p.source.omitted_count:
        out += ["", f"{p.source.omitted_count} path(s) were left out of the isolated copy (version-control data, "
                    "symlinks, credential-like files)."]  # fmt: skip
    out += ["", f"Original repository unchanged: {'yes' if p.original_repository_unchanged else 'NO'}", p.notice]
    if p.preview and p.status is PatchStatus.PREPARED:
        out.append(f"To write the patch files after reviewing the plan: --output-dir <dir> --approve-plan {p.plan_id}")
    return "\n".join(out) + "\n"
