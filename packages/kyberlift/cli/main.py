"""kyberlift command-line interface.

Exit codes for ``kyberlift scan``:
  0  scan completed; no finding rated CRITICAL, HIGH, MEDIUM or UNKNOWN
  1  scan completed; at least one finding needs attention
  2  invalid usage or scan target
  3  the scan could not be completed (analyzer or output failure)
"""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from kyberlift import __version__
from kyberlift.cbom import build_inventory, to_cyclonedx, validation_errors
from kyberlift.crypto_graph import build_graph
from kyberlift.migration_planner import build_plan, render_plan_text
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


def _fail(message: str, code: int) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code)


def render_text(result: ScanResult) -> str:
    s = result.stats
    out = [
        f"Kyberlift scan  {result.root}",
        f"scan id {result.scan_id}   repository {result.repository_id}",
        f"Go files scanned: {s.files_scanned}   skipped files: {s.files_skipped}   "
        f"skipped dirs: {s.dirs_skipped}   parse errors: {s.parse_errors}",
        "",
    ]
    if not result.findings:
        out.append("No supported cryptographic patterns were detected.")
    ordered = sorted(result.findings, key=lambda f: (_ORDER.index(f.risk_level), f.file_path, f.start_line))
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
    path: Annotated[Path, typer.Argument(help="Directory containing Go source to scan.", show_default=False)],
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

    rendered = result.model_dump_json(indent=2) + "\n" if output_format is OutputFormat.json else render_text(result)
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
    needs_attention = any(f.risk_level in ATTENTION for f in result.findings)
    raise typer.Exit(EXIT_FINDINGS if needs_attention and not exit_zero else EXIT_OK)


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
