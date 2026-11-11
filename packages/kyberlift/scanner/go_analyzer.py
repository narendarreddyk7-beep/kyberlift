"""Locate, build and run the Go AST analyzer.

The analyzer only parses source text. It is invoked without a shell, with a
fixed argument vector and a timeout.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

ANALYZER_ENV = "KYBERLIFT_GO_ANALYZER"
ANALYZER_SOURCE_ENV = "KYBERLIFT_GO_ANALYZER_SRC"
DEFAULT_TIMEOUT_SECONDS = 300


class AnalyzerError(RuntimeError):
    """The Go analyzer could not be built or did not complete."""


def _source_dir() -> Path:
    override = os.environ.get(ANALYZER_SOURCE_ENV)
    if override:
        return Path(override)
    # packages/kyberlift/scanner/go_analyzer.py -> repository root
    return Path(__file__).resolve().parents[3] / "go" / "analyzer"


def _source_digest(src: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(src.glob("*")):
        if f.is_file() and (f.suffix == ".go" or f.name == "go.mod") and not f.name.endswith("_test.go"):
            h.update(f.name.encode())
            h.update(f.read_bytes())
    return h.hexdigest()[:16]


def ensure_analyzer() -> Path:
    """Return a path to the analyzer binary, building it if necessary."""
    explicit = os.environ.get(ANALYZER_ENV)
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise AnalyzerError(f"{ANALYZER_ENV} points to {explicit!r}, which is not a file.")
        return p
    src = _source_dir()
    if not (src / "main.go").is_file():
        raise AnalyzerError(
            f"Go analyzer source not found at {src}. Set {ANALYZER_ENV} to a prebuilt binary "
            f"or {ANALYZER_SOURCE_ENV} to the analyzer source directory."
        )
    cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "kyberlift"
    binary = cache / f"kyberlift-go-analyzer-{_source_digest(src)}"
    if binary.is_file():
        return binary
    go = shutil.which("go")
    if go is None:
        raise AnalyzerError(
            "The Go toolchain is required to build the analyzer but 'go' was not found on PATH. "
            f"Install Go 1.24+ or set {ANALYZER_ENV} to a prebuilt analyzer binary."
        )
    cache.mkdir(parents=True, exist_ok=True)
    tmp = binary.with_suffix(f".tmp{os.getpid()}")
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [go, "build", "-o", str(tmp), "."],
        cwd=src,
        capture_output=True,
        text=True,
        timeout=DEFAULT_TIMEOUT_SECONDS,
        check=False,
    )
    if proc.returncode != 0:
        tmp.unlink(missing_ok=True)
        raise AnalyzerError(f"Building the Go analyzer failed:\n{proc.stderr.strip()}")
    tmp.replace(binary)
    return binary


def run_go_analyzer(
    root: Path,
    *,
    max_file_size: int = 1_048_576,
    max_files: int = 20_000,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    binary = ensure_analyzer()
    argv = [str(binary), f"-max-file-size={max_file_size}", f"-max-files={max_files}", "--", str(root)]
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise AnalyzerError(f"Go analyzer timed out after {timeout}s") from exc
    if proc.returncode != 0:
        raise AnalyzerError(proc.stderr.strip() or f"Go analyzer exited with status {proc.returncode}")
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AnalyzerError("Go analyzer produced invalid JSON output") from exc
    if not isinstance(report, dict) or report.get("schema_version") != "1":
        raise AnalyzerError("Go analyzer output has an unsupported schema version")
    return report


def _run_tool(argv: list[str], what: str) -> dict[str, Any]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    except subprocess.TimeoutExpired as exc:
        raise AnalyzerError(f"{what} timed out") from exc
    if proc.returncode != 0:
        raise AnalyzerError(proc.stderr.strip() or f"{what} exited with status {proc.returncode}")
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AnalyzerError(f"{what} produced invalid JSON output") from exc
    if not isinstance(result, dict):
        raise AnalyzerError(f"{what} produced an unexpected result")
    return result


def run_go_rewrite_tls_groups(file: Path, line: int, column: int) -> dict[str, Any]:
    """Ask the Go rewriter for a patched copy of ``file``. The text is returned; no file is written."""
    argv = [str(ensure_analyzer()), "rewrite-tls-groups", f"-line={line}", f"-column={column}", "--", str(file)]
    result = _run_tool(argv, "Go rewriter")
    if result.get("status") not in {"changed", "unchanged", "refused"}:
        raise AnalyzerError("Go rewriter produced an unexpected result")
    return result


def run_go_check_format(file: Path) -> dict[str, Any]:
    """Parse ``file`` and report whether it is in gofmt format (uses go/format; nothing is written)."""
    return _run_tool([str(ensure_analyzer()), "check-format", "--", str(file)], "Go format check")
