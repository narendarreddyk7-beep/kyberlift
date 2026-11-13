"""Decides whether Kyberlift may execute code from a source tree.

Verification compiles and runs the project's code. Directly on this machine
that is allowed only for Kyberlift's own fixtures, recognised by content: the
tree must be byte-identical to a directory under examples/go in this
checkout. There is no override flag. Everything else needs the sandbox
(sandbox.py, docs/security/sandbox.md).
"""

from __future__ import annotations

from functools import cache
from pathlib import Path

from kyberlift.patch_engine.workspace import tree_digest, tree_sha256


def _fixtures_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "examples" / "go"


@cache
def _trusted_digests() -> dict[str, str]:
    base = _fixtures_dir()
    if not base.is_dir():
        return {}
    return {tree_sha256(tree_digest(d)): d.name for d in sorted(base.iterdir()) if d.is_dir()}


def trusted_fixture_name(root: Path) -> str | None:
    """Name of the bundled fixture this tree is identical to, or None."""
    return _trusted_digests().get(tree_sha256(tree_digest(root)))
