"""What the GitHub Action does after scanning: compare with the base scan, write the job summary,
the SARIF file and line annotations, and decide whether the check fails.

Run as ``python -m kyberlift.cli.ci``; the Action passes everything as options, so the logic stays
here, versioned and tested with the rest of Kyberlift.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from kyberlift.cli import formats
from kyberlift.schema import Finding, RiskLevel, ScanResult

LEVELS = ["critical", "high", "medium", "unknown", "low", "never"]
# GitHub shows at most 10 annotations of each kind per step; the rest are in the summary.
MAX_ANNOTATIONS = 10


def _escape(text: str) -> str:
    """Workflow-command escaping for the message part."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(text: str) -> str:
    return _escape(text).replace(":", "%3A").replace(",", "%2C")


def annotation_lines(findings: list[Finding], root_prefix: str) -> list[str]:
    """``::error`` / ``::warning`` lines for the most severe findings, as inline PR annotations.

    These need no code scanning licence, so private repositories without it still see findings on
    the changed lines.
    """
    ordered = sorted(
        (f for f in findings if f.risk_level is not RiskLevel.INFORMATIONAL),
        key=lambda f: (formats.RISK_ORDER.index(f.risk_level), f.file_path, f.start_line),
    )
    out: list[str] = []
    counts = {"error": 0, "warning": 0}
    for f in ordered:
        kind = "error" if f.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH) else "warning"
        if counts[kind] >= MAX_ANNOTATIONS:
            continue
        counts[kind] += 1
        path = f"{root_prefix}{f.file_path}" if root_prefix else f.file_path
        title = f"Kyberlift: {f.algorithm} ({f.risk_level.value})"
        out.append(
            f"::{kind} file={_escape_property(path)},line={f.start_line},endLine={f.end_line},"
            f"title={_escape_property(title)}::{_escape(f.explanation + ' Next step: ' + f.recommended_next_step)}"
        )
    return out


def run(
    head: Path,
    base: Path | None,
    out_dir: Path,
    *,
    fail_on: str,
    gate: str,
    link_base: str | None,
    root_prefix: str,
) -> tuple[int, dict[str, str], list[str]]:
    """Exit code, Action outputs, and annotation lines."""
    result = ScanResult.model_validate_json(head.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif_path = out_dir / "kyberlift.sarif"
    sarif_path.write_text(
        json.dumps(formats.to_sarif(result, uri_prefix=root_prefix), indent=2) + "\n", encoding="utf-8"
    )

    compared = base is not None
    new = formats.new_since(result, formats.load_baseline(base)) if base is not None else None
    summary = formats.render_summary(result, title="Kyberlift scan", link_base=link_base, limit=25)
    if new is not None:
        summary = formats.render_summary(new, title="Kyberlift: new in this pull request", link_base=link_base) + (
            "\n<details><summary>Everything in the repository</summary>\n\n" + summary + "\n</details>\n"
        )
        (out_dir / "kyberlift-new.json").write_text(new.model_dump_json(indent=2) + "\n", encoding="utf-8")
    (out_dir / "kyberlift-summary.md").write_text(summary, encoding="utf-8")

    # The gate looks at new findings when there is a base to compare with; on a push or a schedule
    # with gate "new" there is nothing to compare, so it only reports.
    if gate == "all":
        judged: ScanResult | None = result
    else:
        judged = new
    failing: list[Finding] = []
    if judged is not None and fail_on != "never":
        levels = formats.at_or_above(RiskLevel(fail_on.upper()))
        failing = [f for f in judged.findings if f.risk_level in levels]

    shown = new.findings if new is not None else result.findings
    outputs = {
        "findings": str(result.stats.findings_total),
        "new-findings": str(new.stats.findings_total) if new is not None else "",
        "failing-findings": str(len(failing)),
        "compared-with-base": "true" if compared else "false",
        "sarif-file": str(sarif_path),
        "summary-file": str(out_dir / "kyberlift-summary.md"),
    }
    return (1 if failing else 0), outputs, annotation_lines(shown, root_prefix)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m kyberlift.cli.ci")
    p.add_argument("--head", type=Path, required=True, help="JSON scan of the commit being checked")
    p.add_argument("--base", type=Path, help="JSON scan of the pull request's base commit")
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--fail-on", choices=LEVELS, default="unknown")
    p.add_argument("--gate", choices=["new", "all"], default="new")
    p.add_argument("--link-base")
    p.add_argument("--root-prefix", default="", help="path of the scanned directory inside the repository")
    a = p.parse_args(argv)
    try:
        code, outputs, notes = run(
            a.head, a.base, a.out_dir, fail_on=a.fail_on, gate=a.gate, link_base=a.link_base,
            root_prefix=a.root_prefix,
        )  # fmt: skip
    except (OSError, ValueError) as exc:
        print(f"::error title=Kyberlift::{_escape(str(exc))}")
        return 2
    for line in notes:
        print(line)
    if summary_env := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary_env, "a", encoding="utf-8") as fh:
            fh.write(Path(outputs["summary-file"]).read_text(encoding="utf-8"))
    if output_env := os.environ.get("GITHUB_OUTPUT"):
        with open(output_env, "a", encoding="utf-8") as fh:
            fh.writelines(f"{k}={v}\n" for k, v in outputs.items())
    if code:
        print(
            f"::error title=Kyberlift::{outputs['failing-findings']} finding(s) at or above '{a.fail_on}' "
            + ("introduced by this change." if a.gate == "new" else "in the repository.")
        )
    return code


if __name__ == "__main__":
    sys.exit(main())
