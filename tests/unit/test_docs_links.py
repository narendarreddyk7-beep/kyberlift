"""Every repository path mentioned in the documentation exists."""

import re

import pytest

from ..conftest import REPO_ROOT

DOCS = [REPO_ROOT / "README.md", REPO_ROOT / "PROGRESS.md", REPO_ROOT / "CHANGELOG.md",
        *sorted((REPO_ROOT / "docs").rglob("*.md")), REPO_ROOT / "recipes" / "README.md"]  # fmt: skip
PATH = re.compile(
    r"`((?:(?:docs|scripts|recipes|examples|apps|packages|tests|infrastructure)/|go/analyzer)[A-Za-z0-9_./-]*)`"
)


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(REPO_ROOT)))
def test_referenced_paths_exist(doc):
    missing = []
    for ref in PATH.findall(doc.read_text(encoding="utf-8")):
        ref = ref.rstrip(".")
        if any(ch in ref for ch in "*<>") or ref.startswith(("apps/web/dist", "examples/go/x")):
            continue
        if not (REPO_ROOT / ref).exists():
            missing.append(ref)
    assert not missing, f"{doc.name} mentions paths that do not exist: {missing}"
