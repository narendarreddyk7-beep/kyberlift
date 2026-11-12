"""Fail if a tracked file looks like it contains a credential.

Checks every file `git ls-files` reports (so ignored files such as .env are not read) for
private keys and the token formats of the services Kyberlift talks to. This is a guard against
mistakes, not a complete secret scanner; a dedicated tool such as gitleaks covers far more formats.

Usage: python scripts/scan_secrets.py   (exit 1 and a list of file:line on any match)
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "Anthropic API key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    "OpenAI-style API key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b"),
    "AWS access key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Slack token": re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}"),
}
SKIP_SUFFIXES = {".png", ".ico", ".woff", ".woff2", ".gz", ".svg"}
# Lines that mention a pattern on purpose (this file, docs explaining what is detected).
ALLOW_MARKER = "secret-scan: allow"


# Used only outside a git checkout (for example an extracted archive): generated and local-only paths.
NOT_SOURCE = {".git", ".venv", "node_modules", "dist", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache"}


def tracked_files(root: Path) -> list[Path]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout  # noqa: S607 - git from PATH
    except (OSError, subprocess.CalledProcessError):
        print("not a git checkout: scanning every file except generated and local-only directories")
        return [f for f in root.rglob("*") if f.is_file() and not NOT_SOURCE & set(f.relative_to(root).parts)
                and f.name != ".env"]  # fmt: skip
    return [root / p for p in out.decode().split("\0") if p]


def scan(root: Path) -> list[str]:
    hits = []
    for path in tracked_files(root):
        if path.suffix in SKIP_SUFFIXES or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for no, line in enumerate(text.splitlines(), 1):
            if ALLOW_MARKER in line:
                continue
            for name, pattern in PATTERNS.items():
                if pattern.search(line):
                    hits.append(f"{path.relative_to(root)}:{no}: looks like a {name}")
    return hits


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    hits = scan(root)
    for h in hits:
        print(h)
    print(f"secret scan: {len(hits)} finding(s) in tracked files")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
