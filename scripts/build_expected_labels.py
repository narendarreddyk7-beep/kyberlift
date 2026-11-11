#!/usr/bin/env python3
"""Derive examples/go/expected-findings.json from human-written labels.

Labels live next to the code they describe, as trailing comments:

    key, _ := rsa.GenerateKey(rand.Reader, 2048) // want: go-rsa-keygen

A file whose text contains ``want-parse-error`` is expected to be reported as
a parse error. Lines without a marker are expected to produce no finding.
The scanner is never consulted here, so the labels stay independent of it.

Usage: build_expected_labels.py [--check]
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "examples" / "go"
OUT = ROOT / "expected-findings.json"
WANT = re.compile(r"//\s*want:\s*([a-z0-9\-, ]+)")


def build() -> dict[str, object]:
    fixtures: dict[str, object] = {}
    for d in sorted(p for p in ROOT.iterdir() if p.is_dir()):
        findings: list[dict[str, object]] = []
        parse_errors: list[str] = []
        for f in sorted(d.rglob("*.go")):
            rel = f.relative_to(d).as_posix()
            text = f.read_text(encoding="utf-8")
            if "want-parse-error" in text:
                parse_errors.append(rel)
            for n, line in enumerate(text.splitlines(), 1):
                m = WANT.search(line)
                if m:
                    for rule in sorted(r.strip() for r in m.group(1).split(",") if r.strip()):
                        findings.append({"file_path": rel, "start_line": n, "rule_id": rule})
        fixtures[d.name] = {"findings": findings, "parse_error_files": parse_errors}
    return {
        "description": "Human-labelled expected scanner results, derived from '// want:' markers. "
        "Regenerate with scripts/build_expected_labels.py.",
        "fixtures": fixtures,
    }


def main() -> int:
    rendered = json.dumps(build(), indent=2) + "\n"
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != rendered:
            print(f"{OUT} is out of date; run scripts/build_expected_labels.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
