"""Print the CHANGELOG.md section of one version, plus how to get the image.

python scripts/release_notes.py 0.3.0
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def section(version: str, changelog: str) -> str:
    """The body under '## <version>' up to the next '## ' heading. Empty if there is none."""
    match = re.search(
        rf"^## {re.escape(version)}(?=[ \t]|$)[^\n]*\n(.*?)(?=^## |\Z)", changelog, re.MULTILINE | re.DOTALL
    )
    return match.group(1).strip() if match else ""


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    version = argv[0]
    body = section(version, (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    if not body:
        print(f"CHANGELOG.md has no section for {version}", file=sys.stderr)
        return 1
    print(body)
    print(
        "\n---\n\n**Docker image** (linux/amd64 and linux/arm64):\n\n"
        f"    docker pull ghcr.io/narendarreddyk7-beep/kyberlift:{version}\n\n"
        "Getting started: see the README. Pre-release: no external security review; "
        "measured limits are in docs/benchmark.md."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
