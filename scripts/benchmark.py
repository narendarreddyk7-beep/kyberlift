#!/usr/bin/env python3
"""Measure the Go scanner against human-labelled repositories.

Two sets are measured and reported separately:

* benchmark - tests/benchmark/cases: written after the scanner, to probe it, including cases it
  is expected to miss. Never used to tune rules.
* fixtures  - examples/go: the development fixtures the rules were written against. Scores here
  are optimistic by construction and are shown only for comparison.

Labels are `// want: rule-id[, rule-id]` comments on the line where a reviewer expects the
finding. A prediction counts as a true positive only if file, line and rule id all match.
`go-import-only` notes are informational (an import with no detected operation) and are left
out of precision and recall on both sides; their count is reported.

Usage:
  scripts/benchmark.py            print the report (Markdown)
  scripts/benchmark.py --json     print the raw results
  scripts/benchmark.py --write    write docs/benchmark.md
  scripts/benchmark.py --check    fail if docs/benchmark.md no longer matches the counts
"""

from __future__ import annotations

import json
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from kyberlift.scanner import scan_path

ROOT = Path(__file__).resolve().parents[1]
SETS = {
    "held-out": ROOT / "tests" / "benchmark" / "held-out",
    "regression": ROOT / "tests" / "benchmark" / "cases",
    "fixtures": ROOT / "examples" / "go",
    "python-held-out": ROOT / "tests" / "benchmark" / "python-held-out",
    "python": ROOT / "tests" / "benchmark" / "python",
    "java-held-out": ROOT / "tests" / "benchmark" / "java-held-out",
    "java": ROOT / "tests" / "benchmark" / "java",
}
HELD_OUT = ("held-out", "python-held-out", "java-held-out")
DOC = ROOT / "docs" / "benchmark.md"
WANT = re.compile(r"(?://|#)\s*want:\s*([a-z0-9\-, ]+)")
INFO_ONLY = {"go-import-only", "py-import-only", "java-import-only"}
SKIP_DIRS = {"vendor", "testdata", "node_modules"}

Key = tuple[str, int, str]  # file, line, rule


@dataclass
class CaseResult:
    name: str
    expected: set[Key]
    predicted: set[Key]
    info_notes: int
    seconds: float

    @property
    def tp(self) -> set[Key]:
        return self.expected & self.predicted

    @property
    def fp(self) -> set[Key]:
        return self.predicted - self.expected

    @property
    def fn(self) -> set[Key]:
        return self.expected - self.predicted


@dataclass
class SetResult:
    name: str
    cases: list[CaseResult] = field(default_factory=list)

    def totals(self) -> tuple[int, int, int]:
        return (sum(len(c.tp) for c in self.cases), sum(len(c.fp) for c in self.cases),
                sum(len(c.fn) for c in self.cases))  # fmt: skip

    def per_rule(self) -> dict[str, tuple[int, int, int]]:
        tp: Counter[str] = Counter()
        fp: Counter[str] = Counter()
        fn: Counter[str] = Counter()
        for c in self.cases:
            tp.update(k[2] for k in c.tp)
            fp.update(k[2] for k in c.fp)
            fn.update(k[2] for k in c.fn)
        return {r: (tp[r], fp[r], fn[r]) for r in sorted(set(tp) | set(fp) | set(fn))}


def labels(case_dir: Path) -> set[Key]:
    out: set[Key] = set()
    for f in sorted([*case_dir.rglob("*.go"), *case_dir.rglob("*.py"), *case_dir.rglob("*.java")]):
        rel = f.relative_to(case_dir)
        if SKIP_DIRS & set(rel.parts[:-1]):
            continue  # out of scope by design; labelling them would be scoring a policy choice
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = WANT.search(line)
            if m:
                out |= {(rel.as_posix(), n, r.strip()) for r in m.group(1).split(",") if r.strip()}
    return {k for k in out if k[2] not in INFO_ONLY}


def run_case(case_dir: Path) -> CaseResult:
    start = time.perf_counter()
    result = scan_path(case_dir, repository_id=f"bench-{case_dir.name}")
    seconds = time.perf_counter() - start
    predicted = {(f.file_path, f.start_line, f.source_evidence.rule_id) for f in result.findings}
    info = {k for k in predicted if k[2] in INFO_ONLY}
    return CaseResult(case_dir.name, labels(case_dir), predicted - info, len(info), seconds)


def run() -> list[SetResult]:
    sets = []
    for name, root in SETS.items():
        s = SetResult(name)
        for d in sorted(p for p in root.iterdir() if p.is_dir()):
            s.cases.append(run_case(d))
        sets.append(s)
    return sets


def ratio(a: int, b: int) -> str:
    return "n/a" if b == 0 else f"{a / b:.2f}"


def counts_section(sets: list[SetResult]) -> str:
    """The part of the report that must not change unless the scanner or the labels change."""
    header = ["Set", "Repositories", "Labelled findings", "True positives", "False positives", "False negatives",
              "Precision", "Recall"]  # fmt: skip
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for s in sets:
        tp, fp, fn = s.totals()
        lines.append(f"| {s.name} | {len(s.cases)} | {tp + fn} | {tp} | {fp} | {fn} | {ratio(tp, tp + fp)} | "
                     f"{ratio(tp, tp + fn)} |")  # fmt: skip
    for bench in (x for x in sets if x.name in HELD_OUT):
        lines += ["", f"### {bench.name} set, by rule", "", "| Rule | TP | FP | FN |", "|---|---|---|---|"]
        lines += [f"| `{r}` | {tp} | {fp} | {fn} |" for r, (tp, fp, fn) in bench.per_rule().items()]
        lines += ["", f"### {bench.name} set, every miss and every false alarm", ""]
        for c in bench.cases:
            for f, n, r in sorted(c.fn):
                lines.append(f"- missed `{r}` in `{c.name}/{f}:{n}`")
            for f, n, r in sorted(c.fp):
                lines.append(f"- false alarm `{r}` in `{c.name}/{f}:{n}`")
        if not any(c.fn or c.fp for c in bench.cases):
            lines.append("- none")
    return "\n".join(lines)


BEGIN, END = "<!-- counts:begin -->", "<!-- counts:end -->"


def report(sets: list[SetResult]) -> str:
    timing = []
    for s in sets:
        secs = sorted(c.seconds for c in s.cases)
        timing.append(
            f"| {s.name} | {sum(secs):.2f} s | {secs[len(secs) // 2] * 1000:.0f} ms | {secs[-1] * 1000:.0f} ms |"
        )
    info = sum(c.info_notes for c in sets[0].cases)
    return f"""# Scanner benchmark

Generated by `scripts/benchmark.py --write`. `make benchmark` prints a fresh run and fails if the
counts below no longer match the scanner.

## What is measured

Each repository is a small Go module, Python package or Java source tree with `// want: rule-id`
(Go, Java) or `# want: rule-id` (Python) comments on the lines where a reviewer
expects a finding. A finding is a true positive only when its file, line and rule id all match a
label. `go-import-only`, `py-import-only` and `java-import-only` notes are informational and left out of the scores
({info} such notes in the held-out set).

A correct "I cannot tell" is a true positive, not a false alarm: `go-tls-unresolved-groups` on an
expression the scanner does not evaluate is the right answer, and is labelled as such.

### The three sets

**held-out** (`tests/benchmark/held-out`) is the current probe: written after the latest detection
round, scored once, and never used to change a rule. It is the only honest measure here — but it is
a *probe*, not a sample of real code: every case was chosen because it looked likely to defeat the
scanner (type switches, generics, closures, functions and interfaces of other packages, structs held
in maps and slices, double pointers, and group lists built with `append`). Its recall is therefore
a lower bound, well below what the same scanner scores on ordinary code.

The held-out set is replaced each round. The three earlier probes scored recall 0.40, 0.40 and
0.36 when they were new; each time the scanner was then improved until it found everything in the
probe, and the probe was moved to the regression set. The current probe scores 0.38. Each round
closes the gaps it measured and the next probe finds new ones: the number that describes this
scanner on unfamiliar code is the held-out recall, not the regression score. Its one false alarm
is a "cannot tell": a group list built with `append` is reported as "not statically resolved"
where a reviewer can see that it is classical.

**regression** (`tests/benchmark/cases`) holds the three earlier probes. The rules were changed to
fit them (method and interface resolution, dot imports, `crypto/dsa`, `net/http` TLS entry points,
JWT signing methods; then types shared across the files of a package, embedded fields, aliases,
keys in slices and maps, local function results, TLS 1.2 cipher suites, NaCl box and SSH; then type
assertions, channels, nested struct fields, method values, struct fields of other packages of the
same module, `x509.Parse*` results, SSH fields set by assignment, SSH host key algorithms and NaCl
sign), so it no longer measures anything new; it guards against regressions.

**fixtures** (`examples/go`) is what the rules were originally developed against, so its scores are
optimistic by construction.

**python** and **java** hold the cases each analyzer was written or improved against, so they are
optimistic by construction, like the Go fixtures. They include each language's first held-out set,
which was moved there after the second round fixed its misses (Python scored recall 0.56 and Java
0.50 on those sets when they were new). **python-held-out** and **java-held-out** are new sets,
written after the second round and scored once. No analyzer was changed against them since. After
the real-world trial (`docs/real-world-trial.md`) widened what counts as cryptography a reviewer
would mark, to keys loaded from encoded data and signature algorithm names written as strings,
that scope was applied to every set: it added one label to python-held-out (a key loaded from PEM,
which is now found) and none to java-held-out.

Python's current misses are JWT algorithms held in a module constant, the `PyJWT` class API,
`paramiko.Transport`, and TLS opened by `requests`. Two of Java's three false alarms are again
"algorithm not statically resolved" on lines a reviewer can read (an instance field, and a constant
of a nested class), scored as a miss and a false alarm each. The third is that instance field's
algorithm name reported where the field is defined, because the field is not followed to its use.
Java's other misses are a named-groups array held in a constant, Bouncy Castle's JCA-only algorithm
names, OkHttp, `SSLSocketFactory.getDefault()`, and Nimbus signer classes.

Limits of all sets: the labels were written by the same project that wrote the scanner, not by an
independent reviewer; the repositories are small and synthetic.

## Results

{BEGIN}
{counts_section(sets)}
{END}

## Duration

Wall-clock time of `scan_path` per repository on the machine that generated this file (it varies
between machines and runs, so `--check` ignores it).

| Set | Total | Median | Slowest |
|---|---|---|---|
{chr(10).join(timing)}
"""


def main(argv: list[str]) -> int:
    sets = run()
    if "--json" in argv:
        raw = {
            s.name: [
                {
                    "case": c.name,
                    "tp": sorted(c.tp),
                    "fp": sorted(c.fp),
                    "fn": sorted(c.fn),
                    "seconds": round(c.seconds, 4),
                }
                for c in s.cases
            ]
            for s in sets
        }
        print(json.dumps(raw, indent=2))
        return 0
    if "--check" in argv:
        current = DOC.read_text(encoding="utf-8") if DOC.exists() else ""
        stored = current.split(BEGIN)[-1].split(END)[0].strip() if BEGIN in current else ""
        if stored != counts_section(sets).strip():
            print(f"{DOC.relative_to(ROOT)} is out of date; run scripts/benchmark.py --write", file=sys.stderr)
            return 1
        print(counts_section(sets).split("\n\n")[0])
        return 0
    text = report(sets)
    if "--write" in argv:
        DOC.write_text(text, encoding="utf-8")
        print(f"wrote {DOC.relative_to(ROOT)}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
