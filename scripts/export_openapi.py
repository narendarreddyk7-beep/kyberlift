#!/usr/bin/env python3
"""Write docs/api/openapi.json from the application (no server or database needed).

Usage: export_openapi.py [--check]   (--check fails if the committed file is out of date)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from kyberlift.api.app import create_app
from kyberlift.api.config import Settings

OUT = Path(__file__).resolve().parents[1] / "docs" / "api" / "openapi.json"


def render() -> str:
    return json.dumps(create_app(Settings(database_url="sqlite://")).openapi(), indent=2) + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv[1:]:
        if OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT} is out of date; run scripts/export_openapi.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
