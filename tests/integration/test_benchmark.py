"""The benchmark is part of the test suite so its published numbers cannot drift from the scanner."""

import importlib.util
import sys

from ..conftest import REPO_ROOT

spec = importlib.util.spec_from_file_location("benchmark", REPO_ROOT / "scripts" / "benchmark.py")
benchmark = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = benchmark
spec.loader.exec_module(benchmark)


def test_every_set_exists_and_is_large_enough():
    assert set(benchmark.SETS) == {
        "held-out",
        "regression",
        "fixtures",
        "python-held-out",
        "python",
        "java-held-out",
        "java",
    }
    for name, minimum in [
        ("held-out", 10),
        ("regression", 30),
        ("python-held-out", 10),
        ("python", 10),
        ("java-held-out", 10),
        ("java", 10),
    ]:
        cases = sorted(p for p in benchmark.SETS[name].iterdir() if p.is_dir())
        assert len(cases) >= minimum, name
        assert len([c for c in cases if benchmark.labels(c)]) >= minimum - 8, name


def test_the_held_out_set_still_probes_something():
    """If it ever scores perfectly it has stopped measuring; add harder cases instead
    of publishing the perfect score."""
    held = next(s for s in benchmark.run() if s.name == "held-out")
    tp, fp, fn = held.totals()
    assert fn > 0, "held-out set has no misses left; write new cases before claiming full recall"
    assert fp == 0, "the scanner reported something no reviewer labelled; check it is not a false alarm"
    assert tp > 0


def test_published_counts_match_the_scanner():
    assert benchmark.main(["--check"]) == 0


def test_matching_requires_file_line_and_rule():
    r = benchmark.CaseResult("x", expected={("a.go", 3, "go-rsa-sign")},
                             predicted={("a.go", 4, "go-rsa-sign"), ("a.go", 3, "go-rsa-keygen")},
                             info_notes=0, seconds=0.0)  # fmt: skip
    assert not r.tp and len(r.fp) == 2 and len(r.fn) == 1
