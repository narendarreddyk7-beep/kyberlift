"""Read the checked-out commit of a repository without running git.

Running git inside an untrusted repository can execute commands configured in
that repository's own configuration, so only HEAD and the refs are read.
"""

from __future__ import annotations

import re
from pathlib import Path

_HEX = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_MAX_PACKED_REFS = 32 * 1024 * 1024


def _read(path: Path, limit: int = 4096) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _git_dir(start: Path) -> Path | None:
    for directory in [start, *start.parents]:
        dot = directory / ".git"
        if dot.is_dir():
            return dot
        text = _read(dot)
        if text and text.startswith("gitdir:"):  # worktree or submodule
            target = Path(text[len("gitdir:") :].strip())
            target = target if target.is_absolute() else (directory / target)
            return target if target.is_dir() else None
    return None


def head_commit(start: Path) -> str | None:
    """Commit id that HEAD points to for the repository containing ``start``, or None."""
    git_dir = _git_dir(start.resolve())
    if git_dir is None:
        return None
    head = (_read(git_dir / "HEAD") or "").strip()
    if _HEX.match(head):
        return head
    if not head.startswith("ref:"):
        return None
    ref = head[len("ref:") :].strip()
    if ".." in ref or ref.startswith("/") or not ref.startswith("refs/"):
        return None
    common = git_dir
    common_text = _read(git_dir / "commondir")
    if common_text:
        candidate = Path(common_text.strip())
        common = candidate if candidate.is_absolute() else (git_dir / candidate)
    for base in dict.fromkeys([git_dir, common]):
        value = (_read(base / ref) or "").strip()
        if _HEX.match(value):
            return value
    packed = _read(common / "packed-refs", _MAX_PACKED_REFS)
    for line in (packed or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == ref and _HEX.match(parts[0]):
            return parts[0]
    return None
