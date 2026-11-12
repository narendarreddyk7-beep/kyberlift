"""The benchmark is part of the test suite so its published numbers cannot drift from the scanner."""

import importlib.util
import sys

from ..conftest import REPO_ROOT

spec = importlib.util.spec_from_file_location("benchmark", REPO_ROOT / "scripts" / "benchmark.py")
benchmark = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = benchmark
spec.loader.exec_module(benchmark)


def test_benchmark_set_is_large_enough_and_labelled():
    cases = sorted(p for p in benchmark.SETS["benchmark"].iterdir() if p.is_dir())
    assert len(cases) >= 30
    labelled = [c for c in cases if benchmark.labels(c)]
    assert len(labelled) >= 25  # the rest are deliberate negatives


def test_published_counts_match_the_scanner():
    assert benchmark.main(["--check"]) == 0


def test_matching_requires_file_line_and_rule():
    r = benchmark.CaseResult("x", expected={("a.go", 3, "go-rsa-sign")},
                             predicted={("a.go", 4, "go-rsa-sign"), ("a.go", 3, "go-rsa-keygen")},
                             info_notes=0, seconds=0.0)  # fmt: skip
    assert not r.tp and len(r.fp) == 2 and len(r.fn) == 1
