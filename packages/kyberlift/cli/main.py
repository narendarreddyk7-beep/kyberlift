"""kyberlift command-line interface.

Exit codes for ``kyberlift scan``:
  0  scan completed; no reported finding at or above the --fail-on level (default: unknown,
     that is CRITICAL, HIGH, MEDIUM or UNKNOWN)
  1  scan completed; at least one reported finding is at or above that level
  2  invalid usage or scan target
  3  the scan could not be completed (analyzer or output failure)

"Reported" means after --skip-test-code and --baseline have been applied.
"""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer
from pydantic import ValidationError

from kyberlift import __version__
from kyberlift.cbom import build_inventory, to_cyclonedx, validation_errors
from kyberlift.cli import formats
from kyberlift.crypto_graph import build_graph
from kyberlift.migration_planner import build_plan, render_plan_text
from kyberlift.patch_engine import (
    ArtifactError,
    PatchError,
    PatchNotApproved,
    PatchStatus,
    PatchUsageError,
    generate_patch,
    render_patch_text,
    write_artifacts,
)
from kyberlift.recipe_engine import load_recipes
from kyberlift.risk_engine import (
    ContextError,
    DataSensitivity,
    Exposure,
    RiskContext,
    build_report,
    load_context,
    render_markdown,
)
from kyberlift.scanner import AnalyzerError, ScanInputError, scan_path
from kyberlift.schema import RiskLevel, ScanResult
from kyberlift.verifier import VerificationStatus, VerifyUsageError, render_verification_text, verify_patch

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_FAILURE = 0, 1, 2, 3
ATTENTION = {RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.UNKNOWN}
_ORDER = [
    RiskLevel.CRITICAL,
    RiskLevel.HIGH,
    RiskLevel.MEDIUM,
    RiskLevel.UNKNOWN,
    RiskLevel.LOW,
    RiskLevel.INFORMATIONAL,
]

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Kyberlift: discover cryptographic usage and plan post-quantum migrations.",
)


class OutputFormat(StrEnum):
    text = "text"
    json = "json"
    sarif = "sarif"
    markdown = "markdown"


class FailOn(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    unknown = "unknown"
    low = "low"
    never = "never"


def _version(value: bool) -> None:
    if value:
        from kyberlift import __version__

        typer.echo(f"kyberlift {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Print the version and exit.")
    ] = False,
) -> None:
    """Kyberlift: discover cryptographic usage and plan post-quantum migrations."""


def _fail(message: str, code: int) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code)


def render_text(result: ScanResult) -> str:
    s = result.stats
    out = [
        f"Kyberlift scan  {result.root}",
        f"scan id {result.scan_id}   repository {result.repository_id}",
        f"files scanned: {s.files_scanned}   skipped files: {s.files_skipped}   "
        f"skipped dirs: {s.dirs_skipped}   parse errors: {s.parse_errors}",
        "",
    ]
    if not result.findings:
        out.append("No supported cryptographic patterns were detected.")
    # A file that only imports a crypto library is listed once per library, not once per file; the
    # JSON output keeps every one.
    imports = [f for f in result.findings if formats.is_import_only(f)]
    ordered = sorted(
        (f for f in result.findings if not formats.is_import_only(f)),
        key=lambda f: (_ORDER.index(f.risk_level), f.file_path, f.start_line),
    )
    for f in ordered:
        ev = f.source_evidence
        out.append(f"[{f.risk_level.value}] {f.algorithm}  ({f.cryptographic_purpose.value})")
        out.append(f"  id         {f.finding_id}   rule {ev.rule_id}")
        out.append(
            f"  location   {f.file_path}:{f.start_line}" + (f"-{f.end_line}" if f.end_line != f.start_line else "")
        )
        out.append(f"  evidence   {ev.detection_kind.value} {ev.symbol}   confidence {f.confidence.value}")
        for line in ev.snippet.splitlines():
            out.append(f"             | {line.replace(chr(9), '    ')}")
        out.append(f"  quantum    {f.quantum_relevance.value}")
        out.append(f"  what       {f.explanation}")
        out.append(f"  why        {f.risk_rationale}")
        for a in ev.assumptions:
            out.append(f"  assumption {a}")
        out.append(f"  next step  {f.recommended_next_step}")
        out.append("")
    if imports:
        out.append(f"Crypto libraries imported with no use found ({len(imports)} files, INFORMATIONAL):")
        for library, files in formats.group_imports(imports):
            shown = ", ".join(files[:3]) + (f" and {len(files) - 3} more" if len(files) > 3 else "")
            out.append(f"  {library}: {len(files)} file(s), e.g. {shown}")
        out.append("")
    if result.findings:
        out.append("Summary by risk: " + ", ".join(f"{k}={v}" for k, v in s.findings_by_risk.items()))
    for pe in result.parse_errors:
        out.append(f"parse error: {pe.message}")
    for sk in result.skipped_files:
        out.append(f"skipped: {sk.path} ({sk.reason})")
    if s.truncated:
        out.append("warning: file limit reached; the scan is incomplete.")
    out += ["", "Note: " + result.coverage_notice]
    return "\n".join(out) + "\n"


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Directory with Go, Python or Java source to scan.", show_default=False)],
    output_format: Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")] = OutputFormat.text,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to this file instead of stdout.")
    ] = None,
    repository_id: Annotated[
        str | None, typer.Option(help="Identifier recorded in findings (default: derived from the path).")
    ] = None,
    max_file_size: Annotated[
        int, typer.Option(min=1, help="Skip source files larger than this many bytes.")
    ] = 1_048_576,
    max_files: Annotated[int, typer.Option(min=1, help="Stop after this many source files.")] = 20_000,
    exit_zero: Annotated[bool, typer.Option("--exit-zero", help="Exit 0 even when findings need attention.")] = False,
    fail_on: Annotated[
        FailOn, typer.Option("--fail-on", help="Exit 1 when a reported finding is at or above this risk.")
    ] = FailOn.unknown,
    baseline: Annotated[
        Path | None,
        typer.Option(help="A previous 'scan -f json' result: report only findings that are not in it."),
    ] = None,
    skip_test_code: Annotated[
        bool, typer.Option("--skip-test-code", help="Leave out findings in test files and test folders.")
    ] = False,
    link_base: Annotated[
        str | None, typer.Option(help="Markdown only: URL that file paths are appended to, to make links.")
    ] = None,
) -> None:
    """Scan a directory for cryptographic usage (static analysis only; nothing is executed)."""
    if output is not None and output.is_dir():
        raise _fail(f"--output must be a file path, but {output} is a directory.", EXIT_USAGE)
    if output is not None and not output.parent.is_dir():
        raise _fail(f"Directory for --output does not exist: {output.parent}", EXIT_USAGE)
    try:
        result = scan_path(path, repository_id=repository_id, max_file_size=max_file_size, max_files=max_files)
    except ScanInputError as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    except AnalyzerError as exc:
        raise _fail(str(exc), EXIT_FAILURE) from exc
    if skip_test_code:
        result = formats.without_test_code(result)
    if baseline is not None:
        try:
            result = formats.new_since(result, formats.load_baseline(baseline))
        except formats.BaselineError as exc:
            raise _fail(str(exc), EXIT_USAGE) from exc

    if output_format is OutputFormat.json:
        rendered = result.model_dump_json(indent=2) + "\n"
    elif output_format is OutputFormat.sarif:
        rendered = json.dumps(formats.to_sarif(result), indent=2) + "\n"
    elif output_format is OutputFormat.markdown:
        title = "Kyberlift: new findings" if baseline is not None else "Kyberlift scan"
        rendered = formats.render_summary(result, title=title, link_base=link_base)
    else:
        rendered = render_text(result)
    if output is None:
        typer.echo(rendered, nl=False)
    else:
        try:
            output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            raise _fail(f"Could not write {output}: {exc.strerror}", EXIT_FAILURE) from exc
        typer.echo(
            f"Wrote {result.stats.findings_total} finding(s) from {result.stats.files_scanned} file(s) to {output}",
            err=True,
        )
    if exit_zero or fail_on is FailOn.never:
        raise typer.Exit(EXIT_OK)
    gate = formats.at_or_above(RiskLevel(fail_on.value.upper()))
    needs_attention = any(f.risk_level in gate for f in result.findings)
    raise typer.Exit(EXIT_FINDINGS if needs_attention else EXIT_OK)


@app.command()
def cbom(
    path: Annotated[
        Path | None, typer.Argument(help="Directory to scan. Omit when using --from-findings.", show_default=False)
    ] = None,
    from_findings: Annotated[
        Path | None, typer.Option(help="Build the CBOM from a JSON file written by 'kyberlift scan --format json'.")
    ] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write the CBOM to this file.")] = None,
) -> None:
    """Export a CycloneDX 1.7 Cryptographic Bill of Materials (validated before it is written)."""
    if (path is None) == (from_findings is None):
        raise _fail("Provide either a directory to scan or --from-findings, not both.", EXIT_USAGE)
    if output is not None and (output.is_dir() or not output.parent.is_dir()):
        raise _fail(f"--output must be a file in an existing directory: {output}", EXIT_USAGE)
    try:
        if from_findings is not None:
            if not from_findings.is_file():
                raise _fail(f"Findings file not found: {from_findings}", EXIT_USAGE)
            result = ScanResult.model_validate_json(from_findings.read_text(encoding="utf-8"))
        else:
            assert path is not None
            result = scan_path(path)
    except ValidationError as exc:
        raise _fail(
            f"{from_findings} is not a Kyberlift scan result ({exc.error_count()} problem(s)).", EXIT_USAGE
        ) from exc
    except ScanInputError as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    except AnalyzerError as exc:
        raise _fail(str(exc), EXIT_FAILURE) from exc
    inventory = build_inventory(result)
    bom = to_cyclonedx(inventory)
    errors = validation_errors(bom)
    if errors:
        raise _fail(
            "Generated CBOM failed CycloneDX 1.7 validation; nothing was written.\n" + "\n".join(errors), EXIT_FAILURE
        )
    rendered = json.dumps(bom, indent=2) + "\n"
    if output is None:
        typer.echo(rendered, nl=False)
    else:
        try:
            output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            raise _fail(f"Could not write {output}: {exc.strerror}", EXIT_FAILURE) from exc
        typer.echo(
            f"Wrote CycloneDX 1.7 CBOM with {len(inventory.assets)} cryptographic asset(s) to {output} "
            f"(schema validation passed; {inventory.excluded_import_only} import-only finding(s) excluded)",
            err=True,
        )


def _load_result(path: Path | None, from_findings: Path | None) -> ScanResult:
    if (path is None) == (from_findings is None):
        raise _fail("Provide either a directory to scan or --from-findings, not both.", EXIT_USAGE)
    try:
        if from_findings is not None:
            if not from_findings.is_file():
                raise _fail(f"Findings file not found: {from_findings}", EXIT_USAGE)
            return ScanResult.model_validate_json(from_findings.read_text(encoding="utf-8"))
        assert path is not None
        return scan_path(path)
    except ValidationError as exc:
        raise _fail(
            f"{from_findings} is not a Kyberlift scan result ({exc.error_count()} problem(s)).", EXIT_USAGE
        ) from exc
    except ScanInputError as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    except AnalyzerError as exc:
        raise _fail(str(exc), EXIT_FAILURE) from exc


def _emit(rendered: str, output: Path | None, what: str) -> None:
    if output is None:
        typer.echo(rendered, nl=False)
        return
    if output.is_dir() or not output.parent.is_dir():
        raise _fail(f"--output must be a file in an existing directory: {output}", EXIT_USAGE)
    try:
        output.write_text(rendered, encoding="utf-8")
    except OSError as exc:
        raise _fail(f"Could not write {output}: {exc.strerror}", EXIT_FAILURE) from exc
    typer.echo(f"Wrote {what} to {output}", err=True)


class ReportFormat(StrEnum):
    markdown = "markdown"
    json = "json"


@app.command()
def report(
    path: Annotated[Path | None, typer.Argument(help="Directory to scan. Omit when using --from-findings.")] = None,
    from_findings: Annotated[Path | None, typer.Option(help="Use a JSON file written by 'kyberlift scan'.")] = None,
    context: Annotated[
        Path | None, typer.Option(help="JSON file with data_sensitivity, exposure, long_lived_signatures.")
    ] = None,
    data_sensitivity: Annotated[DataSensitivity | None, typer.Option(help="Overrides the context file.")] = None,
    exposure: Annotated[Exposure | None, typer.Option(help="Overrides the context file.")] = None,
    long_lived_signatures: Annotated[
        bool | None,
        typer.Option("--long-lived-signatures/--short-lived-signatures", help="Overrides the context file."),
    ] = None,
    output_format: Annotated[ReportFormat, typer.Option("--format", "-f")] = ReportFormat.markdown,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write the report to this file.")] = None,
) -> None:
    """Risk assessment and migration report. Levels are baselines until you provide context."""
    try:
        ctx = load_context(context) if context is not None else RiskContext()
    except ContextError as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    updates: dict[str, object] = {}
    if data_sensitivity is not None:
        updates["data_sensitivity"] = data_sensitivity
    if exposure is not None:
        updates["exposure"] = exposure
    if long_lived_signatures is not None:
        updates["long_lived_signatures"] = long_lived_signatures
    ctx = ctx.model_copy(update=updates)
    rep = build_report(_load_result(path, from_findings), ctx)
    rendered = rep.model_dump_json(indent=2) + "\n" if output_format is ReportFormat.json else render_markdown(rep)
    _emit(rendered, output, f"migration report ({rep.total_findings} finding(s))")


@app.command()
def graph(
    path: Annotated[Path | None, typer.Argument(help="Directory to scan. Omit when using --from-findings.")] = None,
    from_findings: Annotated[Path | None, typer.Option(help="Use a JSON file written by 'kyberlift scan'.")] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write the graph JSON to this file.")] = None,
) -> None:
    """Export the crypto usage graph (repository, files, operations, algorithms, libraries) as JSON."""
    g = build_graph(_load_result(path, from_findings))
    _emit(g.model_dump_json(indent=2) + "\n", output, f"usage graph ({len(g.nodes)} nodes, {len(g.edges)} edges)")


def _context_from(context: Path | None) -> RiskContext:
    try:
        return load_context(context) if context is not None else RiskContext()
    except ContextError as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc


@app.command()
def plan(
    path: Annotated[Path | None, typer.Argument(help="Directory to scan. Omit when using --from-findings.")] = None,
    from_findings: Annotated[Path | None, typer.Option(help="Use a JSON file written by 'kyberlift scan'.")] = None,
    context: Annotated[Path | None, typer.Option(help="Risk context JSON file (see 'kyberlift report').")] = None,
    output_format: Annotated[OutputFormat, typer.Option("--format", "-f")] = OutputFormat.text,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write the plan to this file.")] = None,
) -> None:
    """Produce a migration plan. Read-only: no source file is modified and no patch is generated."""
    p = build_plan(_load_result(path, from_findings), _context_from(context))
    rendered = p.model_dump_json(indent=2) + "\n" if output_format is OutputFormat.json else render_plan_text(p)
    _emit(rendered, output, f"migration plan {p.plan_id} ({len(p.items)} planned change(s))")


@app.command()
def patch(
    path: Annotated[Path, typer.Argument(help="Repository directory. It is never modified.", show_default=False)],
    recipe: Annotated[str, typer.Option("--recipe", "-r", help="Recipe to apply (see 'kyberlift recipes').")],
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the proposed diff; write nothing.")] = False,
    output_dir: Annotated[
        Path | None, typer.Option(help="New or empty directory outside the repository for the patch files.")
    ] = None,
    approve_plan: Annotated[
        str | None, typer.Option(help="Id of the plan you reviewed ('kyberlift plan'). Required with --output-dir.")
    ] = None,
    finding: Annotated[list[str] | None, typer.Option("--finding", help="Limit to these finding ids.")] = None,
    no_tests: Annotated[bool, typer.Option("--no-tests", help="Do not generate regression tests.")] = False,
    context: Annotated[Path | None, typer.Option(help="Risk context JSON file.")] = None,
    output_format: Annotated[OutputFormat, typer.Option("--format", "-f")] = OutputFormat.text,
) -> None:
    """Generate a reviewable patch on an isolated copy. The repository itself is never changed.

    Exit codes: 0 patch prepared or nothing to change, 2 usage error or missing approval, 3 a check failed.
    """
    if dry_run == (output_dir is not None):
        raise _fail("Choose exactly one of --dry-run (preview) or --output-dir (write patch files).", EXIT_USAGE)
    if dry_run and approve_plan is not None:
        raise _fail("--approve-plan only applies with --output-dir; a dry run needs no approval.", EXIT_USAGE)
    try:
        result = generate_patch(
            path, recipe, approved_plan_id=approve_plan, preview=dry_run, finding_ids=finding or None,
            include_tests=not no_tests, ctx=_context_from(context),
        )  # fmt: skip
    except (PatchNotApproved, PatchUsageError, ScanInputError) as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    except (PatchError, AnalyzerError) as exc:
        raise _fail(str(exc), EXIT_FAILURE) from exc
    if output_format is OutputFormat.json:
        typer.echo(result.model_dump_json(indent=2))
    else:
        typer.echo(render_patch_text(result), nl=False)
    if output_dir is not None and result.status is PatchStatus.PREPARED:
        try:
            written = write_artifacts(result, output_dir)
        except ArtifactError as exc:
            raise _fail(str(exc), EXIT_USAGE) from exc
        except OSError as exc:
            raise _fail(f"Could not write patch files to {output_dir}: {exc.strerror}", EXIT_FAILURE) from exc
        typer.echo(f"Wrote {', '.join(written)} to {output_dir}", err=True)
    if result.status is PatchStatus.FAILED:
        raise typer.Exit(EXIT_FAILURE)


@app.command()
def verify(
    path: Annotated[Path, typer.Argument(help="Repository directory the patch was made for. Never modified.")],
    patch_dir: Annotated[Path, typer.Option(help="Directory written by 'kyberlift patch --output-dir'.")],
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the evidence report (JSON) here.")
    ] = None,
    output_format: Annotated[OutputFormat, typer.Option("--format", "-f")] = OutputFormat.text,
) -> None:
    """Build and test a prepared patch in an isolated copy and produce an evidence report.

    Kyberlift's own fixtures run directly. Any other code runs only inside the sandbox
    (KYBERLIFT_SANDBOX_IMAGE, see 'kyberlift sandbox check'); without one it is BLOCKED.
    Exit codes: 0 PASSED, 1 PARTIAL, 2 usage error, 3 FAILED, 4 BLOCKED.
    """
    from kyberlift.verifier.sandbox import SandboxConfig, SandboxUnavailable

    try:
        v = verify_patch(path, patch_dir, SandboxConfig.from_env())
    except (VerifyUsageError, SandboxUnavailable) as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    report = v.model_dump_json(indent=2) + "\n"
    typer.echo(report if output_format is OutputFormat.json else render_verification_text(v), nl=False)
    if output is not None:
        _emit(report, output, f"evidence report {v.verification_id}")
    codes = {VerificationStatus.PASSED: 0, VerificationStatus.PARTIAL: 1, VerificationStatus.FAILED: 3}
    raise typer.Exit(codes.get(v.status, 4))


@app.command()
def explain(
    path: Annotated[Path, typer.Argument(help="Directory to scan.")],
    finding: Annotated[str, typer.Option("--finding", help="Finding id (see 'kyberlift scan').")],
    include_code: Annotated[
        bool,
        typer.Option(
            "--include-code",
            help="Also send the code snippet (external providers need KYBERLIFT_AI_ALLOW_CODE_TO_EXTERNAL).",
        ),
    ] = False,
    output_format: Annotated[OutputFormat, typer.Option("--format", "-f")] = OutputFormat.text,
) -> None:
    """Explain one finding. Always prints the deterministic analysis; adds an AI explanation only if configured."""
    from kyberlift.ai_assistant import AIConfigError, AISettings, Assistant, make_provider

    try:
        settings = AISettings.from_env()
    except AIConfigError as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    result = _load_result(path, None)
    f = next((x for x in result.findings if x.finding_id == finding), None)
    if f is None:
        raise _fail(f"No finding {finding} in this scan.", EXIT_USAGE)
    out = Assistant(settings, make_provider(settings)).explain_finding(f, include_code=include_code)
    if output_format is OutputFormat.json:
        typer.echo(out.model_dump_json(indent=2))
        return
    typer.echo(f"{f.finding_id}  {f.algorithm}  {f.file_path}:{f.start_line}\n\nDeterministic analysis (authoritative)")
    for k, v in out.deterministic.items():
        typer.echo(f"  {k}: {v}")
    typer.echo("")
    if out.ai_text:
        typer.echo(f"AI explanation ({out.note})\n{out.ai_text}\n")
    else:
        typer.echo(out.note)
    for w in out.warnings:
        typer.echo(f"warning: {w}")
    typer.echo(f"AI used: {out.ai_used}; external service: {out.external}; source code sent: {out.code_sent}")


if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from kyberlift.api.models import User

LOOPBACK = {"127.0.0.1", "localhost", "::1"}

github_app = typer.Typer(help="GitHub App integration (pull requests for verified migrations).", no_args_is_help=True)
app.add_typer(github_app, name="github")


@github_app.command("status")
def github_status() -> None:
    """Show which GitHub App settings are present (values are never printed)."""
    from kyberlift.github_integration import GitHubSettings

    for key, value in GitHubSettings.from_env().status().items():
        typer.echo(f"{key:22} {value}")


@github_app.command("pr")
def github_pr(
    path: Annotated[Path, typer.Argument(help="Local repository the patch was made for. Never modified.")],
    patch_dir: Annotated[Path, typer.Option(help="Directory written by 'kyberlift patch --output-dir'.")],
    evidence: Annotated[Path, typer.Option(help="Evidence report written by 'kyberlift verify --output'.")],
    github_repo: Annotated[
        str, typer.Option(help="Target repository, owner/name. The GitHub App must be installed on it.")
    ],
    approve: Annotated[bool, typer.Option("--approve", help="Create the branch and open the pull request.")] = False,
    draft: Annotated[bool, typer.Option("--draft", help="Open the pull request as a draft.")] = False,
) -> None:
    """Open a pull request for a PASSED verification. Without --approve, only shows what would be sent.

    Kyberlift creates one new branch and one commit, then opens the pull request. It never merges,
    never overwrites a branch and never changes repository settings.
    """
    from kyberlift.github_integration import (
        GitHubClient,
        GitHubError,
        GitHubNotConfigured,
        GitHubSettings,
        PullRequestRefused,
        open_pull_request,
        pr_body,
        pr_title,
    )
    from kyberlift.verifier.engine import Verification, load_patch_dir

    try:
        patch, _files = load_patch_dir(patch_dir)
        verification = Verification.model_validate_json(evidence.read_text(encoding="utf-8"))
    except (VerifyUsageError, OSError, ValidationError) as exc:
        raise _fail(f"Could not load the patch or evidence: {exc}", EXIT_USAGE) from exc
    if not approve:
        typer.echo(f"Title: {pr_title(patch)}\n\n{pr_body(patch, verification)}")
        raise _fail("Nothing was sent to GitHub. Review the description above, then add --approve.", EXIT_USAGE)
    try:
        with GitHubClient(GitHubSettings.from_env()) as gh:
            result = open_pull_request(gh, patch=patch, verification=verification, local_root=path,
                                       github_repository=github_repo, approve=True, draft=draft)  # fmt: skip
    except (PullRequestRefused, GitHubNotConfigured) as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    except GitHubError as exc:
        raise _fail(str(exc), EXIT_FAILURE) from exc
    typer.echo(f"Opened pull request #{result.number}: {result.url}")
    typer.echo(
        f"Branch {result.branch} (base {result.base_branch} at {result.base_sha[:12]}); "
        f"files: {', '.join(result.files)}"
    )
    typer.echo("Nothing was merged. Review the pull request on GitHub.")


db_app = typer.Typer(help="Database maintenance for the API.", no_args_is_help=True)
app.add_typer(db_app, name="db")


@db_app.command("upgrade")
def db_upgrade() -> None:
    """Apply all database migrations to KYBERLIFT_DATABASE_URL."""
    from kyberlift.api.config import Settings
    from kyberlift.api.db import upgrade

    url = Settings.from_env().database_url
    upgrade(url)
    typer.echo(f"Database is at the latest schema ({url.split('@')[-1]}).")


@app.command()
def serve(
    host: Annotated[
        str, typer.Option(help="Interface to bind. Other than loopback needs an admin account or KYBERLIFT_API_TOKEN.")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8000,
) -> None:
    """Run the HTTP API (settings come from KYBERLIFT_* environment variables)."""
    import uvicorn

    from kyberlift.api.auth import accounts_exist
    from kyberlift.api.config import Settings
    from kyberlift.api.db import make_engine, make_session_factory, upgrade

    settings = Settings.from_env()
    if host not in LOOPBACK:
        upgrade(settings.database_url)
        with make_session_factory(make_engine(settings.database_url))() as db:
            has_accounts = accounts_exist(db)
        if not settings.api_token and not has_accounts:
            raise _fail(
                "Refusing to listen on a non-loopback address in local single-user mode. "
                "Create an admin first (kyberlift users add NAME --role admin) or set KYBERLIFT_API_TOKEN.",
                EXIT_USAGE,
            )
        if set(settings.allowed_hosts) <= LOOPBACK:
            typer.echo(
                "warning: KYBERLIFT_ALLOWED_HOSTS only lists loopback names, so requests that use this "
                "machine's network name or address will be refused with host_not_allowed.",
                err=True,
            )
        if not settings.cookie_secure:
            typer.echo(
                "warning: KYBERLIFT_COOKIE_SECURE is off. Serve over HTTPS (for example behind a reverse proxy) "
                "and set it to true, or session cookies can be read on the network.",
                err=True,
            )
    uvicorn.run("kyberlift.api.app:create_app", factory=True, host=host, port=port)


@app.command()
def worker(
    kinds: Annotated[
        str, typer.Option(help="Comma-separated job kinds to take: scan, preview, verify. Default: all.")
    ] = "",
    name: Annotated[str, typer.Option(help="Recorded on each job this worker runs.")] = "worker-external",
) -> None:
    """Run queued jobs in this process instead of inside the API.

    For sandboxed verification: run this where Docker is, with --kinds verify, and start the
    API with KYBERLIFT_WORKER_KINDS=scan,preview so that the API itself never talks to Docker.
    """
    import signal
    import threading

    from kyberlift.api import job_handlers  # noqa: F401 - registers the handlers
    from kyberlift.api.config import Settings, parse_kinds
    from kyberlift.api.db import make_engine, make_session_factory, upgrade
    from kyberlift.api.jobs import JobContext, Worker, recover_interrupted
    from kyberlift.verifier.sandbox import SandboxUnavailable

    try:
        settings = Settings.from_env()
        wanted = parse_kinds(kinds)
    except (ValueError, SandboxUnavailable) as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    upgrade(settings.database_url)
    sessions = make_session_factory(make_engine(settings.database_url))
    failed = recover_interrupted(sessions, name)
    if failed:
        typer.echo(f"Marked {failed} job(s) from a previous run of '{name}' as interrupted.", err=True)
    w = Worker(sessions, JobContext(settings=settings), name=name, kinds=wanted)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    sandbox = f"sandbox {settings.sandbox.runtime}/{settings.sandbox.image}" if settings.sandbox else "no sandbox"
    typer.echo(f"Worker '{name}' is taking {', '.join(wanted) or 'all'} jobs ({sandbox}). Ctrl+C stops it.", err=True)
    w.start()
    stop.wait()
    typer.echo("Stopping after the current job.", err=True)
    w.stop(timeout=3600)


sandbox_app = typer.Typer(help="The sandbox that builds and tests code from your repositories.", no_args_is_help=True)
app.add_typer(sandbox_app, name="sandbox")


@sandbox_app.command("check")
def sandbox_check() -> None:
    """Start the sandbox once and report whether it can be used. Runs no project code."""
    from kyberlift.verifier.sandbox import Sandbox, SandboxConfig, SandboxUnavailable

    try:
        cfg = SandboxConfig.from_env()
    except SandboxUnavailable as exc:
        raise _fail(f"Sandbox settings are not valid: {exc}", EXIT_USAGE) from exc
    if cfg is None:
        typer.echo("The sandbox is off: KYBERLIFT_SANDBOX_IMAGE is not set.")
        typer.echo("Only Kyberlift's own fixtures can be verified. See docs/security/sandbox.md.")
        raise typer.Exit(EXIT_FINDINGS)
    try:
        with Sandbox(cfg) as box:
            info = box.probe()
    except SandboxUnavailable as exc:
        typer.echo(f"The sandbox cannot be used: {exc}.")
        raise typer.Exit(EXIT_FAILURE) from exc
    typer.echo(f"The sandbox works.\n  runtime   {info.runtime}\n  image     {info.image} ({info.image_id[:19]})\n"
               f"  toolchain {info.go_version} {info.goos_goarch}\n  docker    {info.docker_version}\n"
               f"  limits    {cfg.memory_mb} MB, {cfg.cpus:g} CPUs, {cfg.pids} processes, "
               f"{cfg.step_timeout}s per step")  # fmt: skip


# ---- accounts ------------------------------------------------------------------------------

users_app = typer.Typer(help="Accounts and per-repository access for the API and dashboard.", no_args_is_help=True)
app.add_typer(users_app, name="users")


def _db() -> Session:
    from kyberlift.api.config import Settings
    from kyberlift.api.db import make_engine, make_session_factory, upgrade

    url = Settings.from_env().database_url
    upgrade(url)  # idempotent; makes sure the account tables exist
    return make_session_factory(make_engine(url))()


def _read_password(from_stdin: bool) -> str:
    import sys

    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    return str(typer.prompt("Password (at least 12 characters)", hide_input=True, confirmation_prompt=True))


def _user_or_fail(db: Session, username: str) -> User:
    from kyberlift.api.auth import find_user

    user = find_user(db, username)
    if user is None:
        raise _fail(f"No user named {username!r}.", EXIT_USAGE)
    return user


def _audit(db: Session, action: str, entity_id: str, **detail: object) -> None:
    from kyberlift.api.models import AuditEvent

    db.add(AuditEvent(actor="cli", action=action, entity_type="user", entity_id=entity_id, detail=detail))


@users_app.command("add")
def users_add(
    username: Annotated[str, typer.Argument(help="Lowercase letters, digits, '.', '_' or '-'.")],
    role: Annotated[str, typer.Option(help="viewer, operator or admin. The first account must be admin.")] = "viewer",
    password_stdin: Annotated[bool, typer.Option(help="Read the password from standard input.")] = False,
) -> None:
    """Create an account. Creating the first one ends local single-user mode."""
    from kyberlift.api.auth import Role, create_user

    try:
        parsed = Role.parse(role)
    except ValueError as exc:
        raise _fail(str(exc), EXIT_USAGE) from exc
    with _db() as db:
        try:
            user = create_user(db, username, _read_password(password_stdin), parsed)
        except ValueError as exc:
            raise _fail(str(exc), EXIT_USAGE) from exc
        _audit(db, "user.created", user.id, username=user.username, role=user.role)
        db.commit()
        typer.echo(f"Created {user.username} ({user.role}).")


@users_app.command("list")
def users_list() -> None:
    """List accounts and their repository grants."""
    from sqlalchemy import select

    from kyberlift.api.auth import user_out
    from kyberlift.api.models import Repository, User

    with _db() as db:
        names = {r.id: r.name for r in db.scalars(select(Repository)).all()}
        rows = db.scalars(select(User).order_by(User.username)).all()
        if not rows:
            typer.echo("No accounts. The API runs in local single-user mode (loopback only).")
        for u in rows:
            out = user_out(db, u)
            grants = ", ".join(f"{names.get(k, k)}={v}" for k, v in out["grants"].items()) or "-"  # type: ignore[attr-defined]
            typer.echo(f"{u.username}  {u.role}{'  DISABLED' if u.disabled else ''}  grants: {grants}")


@users_app.command("grant")
def users_grant(
    username: Annotated[str, typer.Argument()],
    repository: Annotated[str, typer.Option(help="Repository id or name, as shown by the dashboard.")],
    role: Annotated[str, typer.Option(help="viewer, operator, or none to remove access.")],
) -> None:
    """Give a user access to one repository (admins already have access to all)."""
    from sqlalchemy import or_, select

    from kyberlift.api.auth import Role, grant
    from kyberlift.api.models import Repository

    with _db() as db:
        user = _user_or_fail(db, username)
        repos = db.scalars(
            select(Repository).where(or_(Repository.id == repository, Repository.name == repository))
        ).all()
        if len(repos) != 1:
            known = ", ".join(sorted(db.scalars(select(Repository.name)).all())) or "none registered yet"
            raise _fail(
                f"{'No' if not repos else 'More than one'} repository matches {repository!r}. "
                f"Registered repositories in this database: {known}.",
                EXIT_USAGE,
            )
        try:
            parsed = None if role.lower() == "none" else Role.parse(role)
            grant(db, user, repos[0].id, parsed)
        except ValueError as exc:
            raise _fail(str(exc), EXIT_USAGE) from exc
        _audit(db, "user.grant", user.id, repository_id=repos[0].id, role=None if parsed is None else parsed.label)
        db.commit()
        typer.echo(f"{user.username} on {repos[0].name}: {role.lower()}")


@users_app.command("disable")
def users_disable(username: Annotated[str, typer.Argument()]) -> None:
    """Disable an account and end its sessions immediately."""
    from kyberlift.api.auth import set_disabled

    with _db() as db:
        user = _user_or_fail(db, username)
        set_disabled(db, user, True)
        _audit(db, "user.disabled", user.id)
        db.commit()
        typer.echo(f"Disabled {user.username}.")


@users_app.command("enable")
def users_enable(username: Annotated[str, typer.Argument()]) -> None:
    """Re-enable a disabled account."""
    from kyberlift.api.auth import set_disabled

    with _db() as db:
        user = _user_or_fail(db, username)
        set_disabled(db, user, False)
        _audit(db, "user.enabled", user.id)
        db.commit()
        typer.echo(f"Enabled {user.username}.")


@users_app.command("passwd")
def users_passwd(
    username: Annotated[str, typer.Argument()],
    password_stdin: Annotated[bool, typer.Option(help="Read the password from standard input.")] = False,
) -> None:
    """Set a new password. The user's existing sessions end."""
    from kyberlift.api.auth import set_password

    with _db() as db:
        user = _user_or_fail(db, username)
        try:
            set_password(db, user, _read_password(password_stdin))
        except ValueError as exc:
            raise _fail(str(exc), EXIT_USAGE) from exc
        _audit(db, "user.password_changed", user.id)
        db.commit()
        typer.echo(f"Password changed for {user.username}; their sessions were ended.")


@app.command()
def recipes(
    recipe_id: Annotated[str | None, typer.Argument(help="Show one recipe in full (JSON).")] = None,
) -> None:
    """List the available migration recipes."""
    available = load_recipes()
    if recipe_id is not None:
        if recipe_id not in available:
            raise _fail(f"Unknown recipe {recipe_id!r}. Available: {', '.join(available)}", EXIT_USAGE)
        typer.echo(available[recipe_id].model_dump_json(indent=2))
        return
    for r in available.values():
        typer.echo(f"{r.recipe_id}  v{r.version}  {r.name}")
        typer.echo(f"    {r.transformation.summary}")


@app.command()
def version() -> None:
    """Print the Kyberlift version."""
    typer.echo(f"kyberlift {__version__}")


if __name__ == "__main__":
    app()
