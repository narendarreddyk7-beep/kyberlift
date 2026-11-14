"""Verification pipeline for a prepared patch.

    check inputs -> isolated copies -> baseline (original) -> apply patch ->
    format -> build -> vet -> existing tests -> generated migration and
    interoperability tests -> before/after snapshot comparison -> report

A status is PASSED only when every required step actually ran and passed.
Code from anything other than Kyberlift's own fixtures (trust.py) is executed
only inside the sandbox (sandbox.py). Without a working sandbox such a run is
BLOCKED before a single command is started.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import time
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ValidationError

from kyberlift import __version__
from kyberlift.patch_engine.engine import Patch, PatchStatus
from kyberlift.patch_engine.gitinfo import head_commit
from kyberlift.patch_engine.workspace import Workspace, WorkspaceError, sha256_bytes, tree_digest, tree_sha256
from kyberlift.scanner.go_analyzer import AnalyzerError, run_go_check_format
from kyberlift.schema import MigrationStatus
from kyberlift.verifier.sandbox import Sandbox, SandboxConfig, SandboxUnavailable
from kyberlift.verifier.trust import trusted_fixture_name

STEP_TIMEOUT = 300
SNAPSHOT_MARK = "KYBERLIFT-SNAPSHOT "
ISOLATION_NOTE = (
    "Commands ran in a private temporary copy with a reduced environment (GOPROXY=off, GOTOOLCHAIN=local, "
    "CGO_ENABLED=0). This is not a security sandbox: there is no network, filesystem or resource isolation, "
    "which is why code runs this way only for Kyberlift's own fixtures. Any other code runs only in the "
    "verification sandbox (docs/security/sandbox.md)."
)


class VerificationStatus(StrEnum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"
    BLOCKED = "BLOCKED"
    NOT_RUN = "NOT_RUN"


class StepStatus(StrEnum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"


class Step(BaseModel):
    name: str
    required: bool
    status: StepStatus
    command: str | None = None
    exit_code: int | None = None
    duration_seconds: float | None = None
    detail: str
    output_tail: str = ""


class TestOutcome(BaseModel):
    package: str
    name: str
    outcome: str  # pass | fail | skip


class Environment(BaseModel):
    go_version: str | None
    goos_goarch: str | None
    host_platform: str
    isolation: str
    trusted_fixture: str | None
    sandbox_runtime: str | None = None  # set only when the commands ran in the sandbox
    sandbox_image: str | None = None
    sandbox_image_id: str | None = None


class ArtifactHash(BaseModel):
    name: str
    sha256: str


class Verification(BaseModel):
    verification_id: str
    status: VerificationStatus
    state: MigrationStatus
    summary: str
    kyberlift_version: str
    executed_at: datetime
    repository_id: str
    root: str
    source_git_commit: str | None
    source_tree_sha256: str
    patch_id: str
    patch_sha256: str
    plan_id: str
    recipe_id: str
    recipe_version: str
    environment: Environment
    steps: list[Step]
    baseline_generated_tests: list[TestOutcome]  # generated tests run against the ORIGINAL source
    existing_tests: list[TestOutcome]
    migration_tests: list[TestOutcome]
    snapshot_differences: dict[str, list[str]]  # configuration -> settings that differ before/after
    artifacts: list[ArtifactHash]
    compatibility_limitations: list[str]
    blocked_reason: str | None = None


class VerifyUsageError(ValueError):
    pass


def load_patch_dir(patch_dir: Path) -> tuple[Patch, dict[str, bytes]]:
    files: dict[str, bytes] = {}
    for name in ["patch.json", "patch.diff", "rollback.diff"]:
        p = patch_dir / name
        if not p.is_file():
            raise VerifyUsageError(f"{patch_dir} is not a Kyberlift patch directory ({name} is missing)")
        files[name] = p.read_bytes()
    if (patch_dir / "tests.diff").is_file():
        files["tests.diff"] = (patch_dir / "tests.diff").read_bytes()
    try:
        patch = Patch.model_validate_json(files["patch.json"])
    except ValidationError as exc:
        raise VerifyUsageError(
            f"{patch_dir / 'patch.json'} is not a Kyberlift patch ({exc.error_count()} problem(s))"
        ) from exc
    return patch, files


def _default_go_cache_writable() -> bool:
    """Whether Go's default build cache ($HOME/.cache/go-build) can be created and written.

    It cannot when a container mounts the home directory as a tmpfs owned by root, for example.
    Go then fails every build with "failed to initialize build cache", which would otherwise be
    reported as the original source not building.
    """
    home = os.environ.get("HOME")
    if not home:
        return False
    cache = Path(home) / ".cache" / "go-build"
    try:
        cache.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False
    return os.access(cache, os.W_OK | os.X_OK)


def _env(scratch: Path) -> dict[str, str]:
    keep = {
        k: os.environ[k]
        for k in ("PATH", "HOME", "GOCACHE", "GOPATH", "GOMODCACHE", "GOROOT", "SystemRoot")
        if k in os.environ
    }
    if "GOCACHE" not in keep and not _default_go_cache_writable():
        # A private cache in this run's own scratch space: slower (nothing is reused), but correct.
        keep["GOCACHE"] = str(scratch / "gocache")
    tmp = scratch / "tmp"
    tmp.mkdir(exist_ok=True)
    return {
        **keep, "TMPDIR": str(tmp), "GOFLAGS": "-mod=mod", "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local",
        "CGO_ENABLED": "0", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CEILING_DIRECTORIES": str(scratch),
    }  # fmt: skip


class _Runner:
    def __init__(self) -> None:
        self.steps: list[Step] = []
        self.sandbox: Sandbox | None = None

    def add(self, name: str, ok: bool | None, detail: str, *, required: bool = True) -> bool:
        status = StepStatus.NOT_RUN if ok is None else StepStatus.PASSED if ok else StepStatus.FAILED
        self.steps.append(Step(name=name, required=required, status=status, detail=detail))
        return bool(ok)

    def run(self, name: str, argv: list[str], cwd: Path, env: dict[str, str], *, required: bool = True,
            ok_detail: str = "", record: bool = True) -> tuple[bool, str]:  # fmt: skip
        start = time.monotonic()
        if self.sandbox is not None and Path(argv[0]).name == "go":
            # The host environment means nothing in there, and the source is mounted read-only,
            # so a build must not try to leave a binary next to it.
            if argv[1] == "build":
                argv = [argv[0], "build", "-o", "/dev/null", *argv[2:]]
            code, out = self.sandbox.run(argv, cwd)
        else:
            try:
                proc = subprocess.run(
                    argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=STEP_TIMEOUT, check=False
                )
                code, out = proc.returncode, proc.stdout + proc.stderr
            except subprocess.TimeoutExpired:
                code, out = -1, f"timed out after {STEP_TIMEOUT}s"
            except OSError as exc:
                code, out = -1, str(exc)
        if record:
            self.steps.append(
                Step(name=name, required=required, status=StepStatus.PASSED if code == 0 else StepStatus.FAILED,
                     command=" ".join([Path(argv[0]).name, *argv[1:]]), exit_code=code,
                     duration_seconds=round(time.monotonic() - start, 2),
                     detail=ok_detail if code == 0 else f"exit status {code}", output_tail=out[-2000:])
            )  # fmt: skip
        return code == 0, out


def _parse_test_json(output: str) -> tuple[list[TestOutcome], dict[str, str]]:
    """Read `go test -json` events: per-test outcomes and logged configuration snapshots."""
    tests: list[TestOutcome] = []
    snapshots: dict[str, str] = {}
    for line in output.splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        name = ev.get("Test")
        if name and ev.get("Action") in {"pass", "fail", "skip"}:
            tests.append(TestOutcome(package=str(ev.get("Package", "")), name=name, outcome=ev["Action"]))
        text = str(ev.get("Output", ""))
        if SNAPSHOT_MARK in text:
            key, _, payload = text.split(SNAPSHOT_MARK, 1)[1].strip().partition(" ")
            snapshots[f"{ev.get('Package', '')}:{key}"] = payload
    return tests, snapshots


def _git_apply(
    r: _Runner, name: str, git: str, diff: bytes, ws: Workspace, env: dict[str, str], record: bool = True
) -> bool:
    f = ws.scratch / f"{name}.diff"
    f.write_bytes(diff)
    ok, _ = r.run(name, [git, "apply", "--whitespace=nowarn", str(f)], ws.path, env,
                  ok_detail="Applied in the isolated copy.", record=record)  # fmt: skip
    return ok


def _blocked(base: dict[str, object], reason: str, steps: list[Step]) -> Verification:
    return Verification(**base, status=VerificationStatus.BLOCKED, state=MigrationStatus.BLOCKED,  # type: ignore[arg-type]
                        summary=f"BLOCKED: {reason}", steps=steps, baseline_generated_tests=[], existing_tests=[],
                        migration_tests=[], snapshot_differences={}, blocked_reason=reason)  # fmt: skip


def verify_patch(
    root: str | os.PathLike[str], patch_dir: str | os.PathLike[str], sandbox: SandboxConfig | None = None
) -> Verification:
    """Verify a prepared patch. With ``sandbox`` every command runs in it, whatever the source;
    without it only Kyberlift's own fixtures are executed, directly on this machine."""
    source = Path(root).expanduser()
    if not source.is_dir():
        raise VerifyUsageError(f"Path is not a directory: {source}")
    source = source.resolve()
    patch, files = load_patch_dir(Path(patch_dir).expanduser())
    digest = tree_digest(source)
    go, git = shutil.which("go"), shutil.which("git")
    fixture = trusted_fixture_name(source)
    go_version = goos = None
    if go:
        probe = subprocess.run(
            [go, "env", "GOVERSION", "GOOS", "GOARCH"], capture_output=True, text=True, timeout=30, check=False
        )
        parts = probe.stdout.split()
        if probe.returncode == 0 and len(parts) == 3:
            go_version, goos = parts[0], f"{parts[1]}/{parts[2]}"
    artifacts = [ArtifactHash(name=n, sha256=sha256_bytes(b)) for n, b in sorted(files.items())]
    artifacts += [ArtifactHash(name=f"generated_tests/{g.path}", sha256=g.sha256) for g in patch.generated_tests]
    executed = datetime.now(UTC)
    base: dict[str, object] = dict(
        verification_id="KLV-" + sha256_bytes(f"{patch.patch_sha256}{tree_sha256(digest)}{executed.isoformat()}".encode())[:16],
        kyberlift_version=__version__, executed_at=executed, repository_id=patch.repository_id, root=str(source),
        source_git_commit=head_commit(source), source_tree_sha256=tree_sha256(digest), patch_id=patch.patch_id,
        patch_sha256=patch.patch_sha256, plan_id=patch.plan_id, recipe_id=patch.recipe_id,
        recipe_version=patch.recipe_version,
        environment=Environment(go_version=go_version, goos_goarch=goos, host_platform=platform.platform(),
                                isolation=ISOLATION_NOTE, trusted_fixture=fixture),
        artifacts=artifacts, compatibility_limitations=[*patch.limitations, *patch.compatibility_warnings],
    )  # fmt: skip
    r = _Runner()

    # --- Check preconditions: nothing is executed unless all of these hold ---
    problems = []
    if patch.preview or patch.status is not PatchStatus.PREPARED or not patch.approval.patch_generation_approved:
        problems.append("the patch is not an approved, prepared patch")
    if sha256_bytes(files["patch.diff"]) != patch.patch_sha256 or files["patch.diff"] != patch.diff.encode():
        problems.append("patch.diff does not match the hash recorded in patch.json")
    if files.get("tests.diff", b"") != patch.tests_diff.encode():
        problems.append("tests.diff does not match patch.json")
    stale = [f.path for f in patch.files if digest.get(f.path) != f.sha256_before]
    if stale:
        problems.append(f"the source differs from the revision the patch was made for ({', '.join(stale)})")
    if not r.add("inputs", not problems, "; ".join(problems) or "Patch files match their recorded hashes and the "
                 "source matches the revision the patch was made for."):  # fmt: skip
        return _blocked(base, "; ".join(problems), r.steps)
    if sandbox is None:
        if fixture is None:
            reason = ("execution of this source is disabled: it is not one of Kyberlift's own fixtures and no sandbox "
                      "is configured (KYBERLIFT_SANDBOX_IMAGE, see docs/security/sandbox.md)")  # fmt: skip
            r.add("trust", False, reason)
            return _blocked(base, reason, r.steps)
        r.add("trust", True, f"Source is byte-identical to the bundled fixture '{fixture}'; commands run directly "
              "on this machine.")  # fmt: skip
        if not go or not git:
            reason = "the Go toolchain and git are required on PATH"
            r.add("toolchain", False, reason)
            return _blocked(base, reason, r.steps)
        return _pipeline(base, r, patch, files, source, go, git, None)
    if not git:
        reason = "git is required on PATH"
        r.add("toolchain", False, reason)
        return _blocked(base, reason, r.steps)
    box = Sandbox(sandbox)
    try:
        try:
            info = box.probe()
        except SandboxUnavailable as exc:
            reason = f"the sandbox is configured but cannot be used: {exc}"
            r.add("trust", False, reason)
            return _blocked(base, reason, r.steps)
        base["environment"] = Environment(
            go_version=info.go_version, goos_goarch=info.goos_goarch, host_platform=platform.platform(),
            isolation=info.describe(sandbox), trusted_fixture=fixture, sandbox_runtime=info.runtime,
            sandbox_image=info.image, sandbox_image_id=info.image_id,
        )  # fmt: skip
        r.add("trust", True, f"The source is treated as untrusted: every command runs in the sandbox "
              f"(runtime {info.runtime}, image {info.image_id[:19]}).")  # fmt: skip
        ok, out = box.fetch_modules(source)
        r.steps.append(Step(name="dependencies", required=True, status=StepStatus.PASSED if ok else StepStatus.FAILED,
                            command="go mod download" if out and ok and "No external" not in out else None,
                            detail=(out if "No external" in out else "Modules were downloaded by a step that saw only "
                                    "go.mod and go.sum, then mounted read-only.") if ok else
                            "the modules named in go.mod could not be downloaded", output_tail="" if ok else out[-2000:]))  # fmt: skip
        if not ok:
            return _blocked(base, "the modules named in go.mod could not be downloaded, so nothing was built", r.steps)
        r.sandbox = box
        return _pipeline(base, r, patch, files, source, "go", git, sandbox.scratch_dir)
    finally:
        box.close()


def _pipeline(base: dict[str, object], r: _Runner, patch: Patch, files: dict[str, bytes], source: Path, go: str,
              git: str, scratch: Path | None) -> Verification:  # fmt: skip
    baseline_tests: list[TestOutcome] = []
    existing: list[TestOutcome] = []
    migration: list[TestOutcome] = []
    differences: dict[str, list[str]] = {}
    try:
        with Workspace.create(source, parent=scratch) as orig, Workspace.create(source, parent=scratch) as ws:
            env_o, env_p = _env(orig.scratch), _env(ws.scratch)
            # --- Baseline: the original must build and pass its own tests, or failures are not the patch's ---
            ok, out = r.run(
                "baseline-build", [go, "build", "./..."], orig.path, env_o, ok_detail="Original source builds."
            )
            ok_t, out_t = r.run("baseline-existing-tests", [go, "test", "-count=1", "./..."], orig.path, env_o,
                                ok_detail="Existing tests pass before the patch (or there are none).")  # fmt: skip
            if not (ok and ok_t):
                return _blocked(base, "the original source does not build or its tests fail before the patch", r.steps)
            before_snap: dict[str, str] = {}
            if "tests.diff" in files and _git_apply(
                r, "baseline-add-generated-tests", git, files["tests.diff"], orig, env_o, record=False
            ):
                _ok, out = r.run("baseline", [go, "test", "-count=1", "-json", "./..."], orig.path, env_o, record=False)
                baseline_tests, before_snap = _parse_test_json(out)

            # --- Apply patch, then format / build / vet / tests ---
            if not _git_apply(r, "apply-patch", git, files["patch.diff"], ws, env_p):
                raise _Stop
            after = ws.digest()
            wrong = [f.path for f in patch.files if after.get(f.path) != f.sha256_after]
            if not r.add("patched-content", not wrong, f"unexpected content in {', '.join(wrong)}" if wrong else
                         "Patched files have exactly the hashes recorded in patch.json."):  # fmt: skip
                raise _Stop
            bad = []
            for f in patch.files:
                if f.path.endswith(".go"):
                    was = run_go_check_format(orig.path / f.path)
                    now = run_go_check_format(ws.path / f.path)
                    if not now.get("parses") or (was.get("formatted") and not now.get("formatted")):
                        bad.append(f.path)
            r.add("format", not bad, f"not gofmt-clean after the patch: {', '.join(bad)}" if bad else
                  "Changed Go files parse and are gofmt-formatted wherever they were before.")  # fmt: skip
            built, _ = r.run("build", [go, "build", "./..."], ws.path, env_p, ok_detail="Patched source builds.")
            if not built:
                raise _Stop
            r.run("vet", [go, "vet", "./..."], ws.path, env_p, ok_detail="go vet reports no problems.")
            ok, out = r.run("existing-tests", [go, "test", "-count=1", "-json", "./..."], ws.path, env_p, record=False)
            existing, _ = _parse_test_json(out)
            if not existing and ok:
                r.add(
                    "existing-tests", None, "The project has no tests of its own, so none could be run.", required=False
                )
            else:
                failed = [t.name for t in existing if t.outcome == "fail"]
                r.add("existing-tests", ok and not failed, f"{len(existing)} existing test(s) pass on the patched source."
                      if ok and not failed else f"existing tests fail on the patched source: {', '.join(failed) or 'build error'}")  # fmt: skip

            # --- Migration-specific and local interoperability tests ---
            if "tests.diff" not in files:
                r.add("migration-tests", None, "No regression tests could be generated for this patch: "
                      + "; ".join(patch.tests_not_generated or ["none available"]))  # fmt: skip
            elif _git_apply(r, "add-generated-tests", git, files["tests.diff"], ws, env_p):
                r.run(
                    "vet-generated-tests",
                    [go, "vet", "./..."],
                    ws.path,
                    env_p,
                    ok_detail="Generated tests pass go vet.",
                )
                ok, out = r.run(
                    "migration-tests", [go, "test", "-count=1", "-json", "./..."], ws.path, env_p, record=False
                )
                migration, after_snap = _parse_test_json(out)
                migration = [t for t in migration if t.name.startswith("TestKyberlift_")]
                failed = sorted(t.name for t in migration if t.outcome == "fail")
                skipped = sorted(t.name for t in migration if t.outcome == "skip")
                passed = [t for t in migration if t.outcome == "pass"]
                hybrid = [t for t in passed if t.name.endswith("_NegotiatesHybridWithHybridOnlyPeer")]
                if not ok or failed or not migration:
                    r.steps.append(Step(name="migration-tests", required=True, status=StepStatus.FAILED,
                                        detail=f"failed: {', '.join(failed) or 'tests did not build or run'}", output_tail=out[-2000:]))  # fmt: skip
                else:
                    r.add("migration-tests", True, f"{len(passed)} generated test(s) passed, {len(skipped)} skipped.")
                    r.add("interoperability", True if hybrid and not skipped else None,
                          f"{len(hybrid)} local handshake(s) with a peer limited to X25519MLKEM768 succeeded, and "
                          "classical-only peers still connected." if hybrid and not skipped else
                          f"Not fully exercised (skipped: {', '.join(skipped) or 'no hybrid handshake test'}).")  # fmt: skip
                    detect = sorted(
                        t.name
                        for t in baseline_tests
                        if t.outcome == "fail" and t.name.endswith("_NegotiatesHybridWithHybridOnlyPeer")
                    )
                    r.add("tests-detect-the-change", True if len(detect) == len(hybrid) and detect else None,
                          f"The same {len(detect)} hybrid handshake test(s) fail on the original source, so they "
                          "measure this change." if len(detect) == len(hybrid) and detect else
                          "The hybrid handshake tests did not all fail on the original source, so passing them proves less.")  # fmt: skip
                    allowed = {"CurvePreferences"} if patch.recipe_id == "go-tls-pq-readiness" else set()
                    unexpected = []
                    for key in sorted(set(before_snap) | set(after_snap)):
                        b, a = json.loads(before_snap.get(key, "{}")), json.loads(after_snap.get(key, "{}"))
                        diff = sorted(k for k in set(b) | set(a) if b.get(k) != a.get(k))
                        if diff:
                            differences[key] = diff
                        unexpected += [f"{key}.{k}" for k in diff if k not in allowed]
                    r.add("behaviour-preserved", (not unexpected) if after_snap and before_snap else None,
                          (f"unexpected setting changes: {', '.join(unexpected)}" if unexpected else
                           "Apart from the key exchange groups, every recorded TLS setting is identical before and after.")
                          if after_snap and before_snap else "No configuration snapshot was available to compare.")  # fmt: skip
    except _Stop:
        pass
    except (WorkspaceError, AnalyzerError) as exc:
        r.add("verifier", False, str(exc))

    failed_steps = [s.name for s in r.steps if s.status is StepStatus.FAILED]
    not_run = [s.name for s in r.steps if s.status is StepStatus.NOT_RUN and s.required]
    if failed_steps:
        status, state = VerificationStatus.FAILED, MigrationStatus.VERIFICATION_FAILED
        summary = f"FAILED: {', '.join(failed_steps)}."
    elif not_run:
        status, state = VerificationStatus.PARTIAL, MigrationStatus.VERIFICATION_PENDING
        summary = f"PARTIAL: everything that ran passed, but these required checks did not run: {', '.join(not_run)}."
    else:
        status, state = VerificationStatus.PASSED, MigrationStatus.VERIFIED
        summary = ("PASSED: the patched source builds, passes go vet and all tests, and negotiates X25519MLKEM768 "
                   "with a compatible local peer. This says nothing about real remote peers.")  # fmt: skip
    return Verification(**base, status=status, state=state, summary=summary, steps=r.steps,  # type: ignore[arg-type]
                        baseline_generated_tests=baseline_tests, existing_tests=existing, migration_tests=migration,
                        snapshot_differences=differences)  # fmt: skip


class _Stop(Exception):
    """A step failed in a way that makes later steps meaningless."""


def render_verification_text(v: Verification) -> str:
    out = [
        f"Kyberlift verification {v.verification_id}  [{v.status.value}]",
        v.summary,
        "",
        f"patch       {v.patch_id}  sha256 {v.patch_sha256[:16]}…  recipe {v.recipe_id} v{v.recipe_version}",
        f"source      {v.root}  tree sha256 {v.source_tree_sha256[:16]}…"
        + (f"  git {v.source_git_commit[:12]}" if v.source_git_commit else ""),
        f"toolchain   {v.environment.go_version or 'not found'} {v.environment.goos_goarch or ''}",
        f"executed    {v.executed_at.isoformat(timespec='seconds')}",
        "",
        "Steps",
    ]
    for s in v.steps:
        timing = f"  ({s.duration_seconds}s)" if s.duration_seconds is not None else ""
        out.append(f"  [{s.status.value}] {s.name}{'' if s.required else ' (optional)'}: {s.detail}{timing}")
        if s.status is StepStatus.FAILED and s.output_tail:
            out += [f"      | {line}" for line in s.output_tail.strip().splitlines()[-15:]]
    if v.migration_tests:
        out += ["", "Generated tests on the patched source"]
        out += [f"  {t.outcome.upper():5} {t.name}" for t in v.migration_tests]
    if v.baseline_generated_tests:
        fails = sorted(t.name for t in v.baseline_generated_tests if t.outcome == "fail")
        out += ["", f"Same tests on the original source: {len(fails)} fail (expected: they test the change)"]
        out += [f"  FAIL  {n}" for n in fails]
    if v.snapshot_differences:
        out += ["", "Settings that differ before/after"]
        out += [f"  {k}: {', '.join(d)}" for k, d in v.snapshot_differences.items()]
    out += ["", "Environment", f"  {v.environment.isolation}", "", "Compatibility limitations"]
    out += [f"  - {x}" for x in v.compatibility_limitations]
    out += ["", "Artifact hashes (sha256)", *[f"  {a.sha256}  {a.name}" for a in v.artifacts], ""]
    return "\n".join(out)
