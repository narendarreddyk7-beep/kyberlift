"""Unified diffs that ``git apply`` and ``patch -p1`` accept, and line-level change accounting."""

from __future__ import annotations

import difflib
import re

_UNSAFE_PATH = re.compile(r'[\x00-\x1f\x7f"\\]')
_NO_NEWLINE = "\n\\ No newline at end of file\n"


class DiffError(ValueError):
    pass


def split_lines(text: str) -> list[str]:
    """Split on LF only, keeping line endings.

    ``str.splitlines`` also breaks on form feeds and Unicode separators, which
    git and patch do not treat as line ends; a diff built that way would not apply.
    """
    parts = text.split("\n")
    lines = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _marked(text: str | None) -> list[str]:
    if text is None:
        return []
    lines = split_lines(text)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += _NO_NEWLINE  # travels with the line whether it is context, removed or added
    return lines


def unified_diff(rel: str, before: str | None, after: str | None, context: int = 3) -> str:
    """Diff for one file. ``before=None`` adds the file, ``after=None`` deletes it."""
    if _UNSAFE_PATH.search(rel) or rel.startswith("/") or ".." in rel.split("/"):
        raise DiffError(f"Path {rel!r} cannot be represented safely in a patch")
    if before == after:
        return ""
    tab = "\t" if " " in rel else ""  # git and patch read a name with spaces up to the tab
    header = f"diff --git a/{rel} b/{rel}\n"
    if before is None:
        header += "new file mode 100644\n"
    elif after is None:
        header += "deleted file mode 100644\n"
    body = difflib.unified_diff(
        _marked(before),
        _marked(after),
        fromfile="/dev/null" if before is None else f"a/{rel}{tab}",
        tofile="/dev/null" if after is None else f"b/{rel}{tab}",
        n=context,
    )
    return header + "".join(body)


def line_changes(before: str, after: str) -> list[tuple[str, int, int, int, int]]:
    """Non-equal opcodes between two texts as (tag, i1, i2, j1, j2) over 0-based line indexes."""
    matcher = difflib.SequenceMatcher(None, split_lines(before), split_lines(after), autojunk=False)
    return [op for op in matcher.get_opcodes() if op[0] != "equal"]


def count_changes(before: str, after: str) -> tuple[int, int]:
    """(lines added, lines removed)."""
    added = removed = 0
    for _tag, i1, i2, j1, j2 in line_changes(before, after):
        removed += i2 - i1
        added += j2 - j1
    return added, removed
