"""The repository walk shared by the analyzers written in Python.

Same rules as the Go analyzer's walk: never follow a symlink, skip ignored and hidden
directories, skip files over the size limit, stop at the file limit, and report every skip.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

Analyze = Callable[[str, str], tuple[list[dict[str, Any]], str | None]]


def walk_and_analyze(
    root: Path,
    *,
    suffix: str,
    ignored_dirs: frozenset[str],
    analyze: Analyze,
    max_file_size: int,
    max_files: int,
    is_ignored_dir: Callable[[Path], bool] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    skipped_files: list[dict[str, str]] = []
    skipped_dirs: list[dict[str, str]] = []
    parse_errors: list[dict[str, str]] = []
    scanned = 0
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        keep = []
        for d in sorted(dirnames):
            full = Path(dirpath) / d
            if full.is_symlink():
                continue
            if d in ignored_dirs or d.startswith(".") or (is_ignored_dir is not None and is_ignored_dir(full)):
                skipped_dirs.append({"path": (rel_dir / d).as_posix(), "reason": "ignored directory"})
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            if not name.endswith(suffix):
                continue
            full = Path(dirpath) / name
            rel = (rel_dir / name).as_posix()
            try:
                st = full.lstat()
            except OSError as exc:
                skipped_files.append({"path": rel, "reason": f"unreadable: {type(exc).__name__}"})
                continue
            if stat.S_ISLNK(st.st_mode):
                skipped_files.append({"path": rel, "reason": "symlink not followed"})
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped_files.append({"path": rel, "reason": "not a regular file"})
                continue
            if st.st_size > max_file_size:
                skipped_files.append(
                    {"path": rel, "reason": f"file larger than limit ({st.st_size} > {max_file_size} bytes)"}
                )
                continue
            if scanned >= max_files:
                truncated = True
                break
            try:
                src = full.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                skipped_files.append({"path": rel, "reason": "not UTF-8 text"})
                continue
            except OSError as exc:
                skipped_files.append({"path": rel, "reason": f"unreadable: {type(exc).__name__}"})
                continue
            scanned += 1
            found, error = analyze(rel, src)
            if error:
                parse_errors.append({"file_path": rel, "message": error})
            findings.extend(found)
        if truncated:
            break
    findings.sort(key=lambda r: (r["file_path"], r["start_line"], r["start_column"], r["rule_id"]))
    return {
        "files_scanned": scanned,
        "skipped_files": skipped_files,
        "skipped_dirs": skipped_dirs,
        "parse_errors": parse_errors,
        "truncated": truncated,
        "findings": findings,
    }
