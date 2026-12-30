"""The benchmark is part of the test suite so its published numbers cannot drift from the scanner."""

import importlib.util
import sys

import pytest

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


@pytest.mark.parametrize("name", benchmark.HELD_OUT)
def test_the_held_out_sets_still_probe_something(name):
    """If one ever scores perfectly it has stopped measuring; add harder cases instead
    of publishing the perfect score."""
    held = next(s for s in benchmark.run() if s.name == name)
    tp, fp, fn = held.totals()
    assert fn > 0, f"{name} has no misses left; write new cases before claiming full recall"
    assert tp > 0


@pytest.mark.parametrize("name", list(benchmark.SETS))
def test_every_false_alarm_is_a_less_specific_report_of_labelled_crypto(name):
    """The README claims the scanner never reports cryptography that is not there. A false alarm is
    allowed only where it reports labelled cryptography less precisely: on a labelled line under another
    rule (for example "algorithm not resolved" where the label names the algorithm), or under the
    labelled rule in the same repository where the labelled use was missed (an algorithm name reported
    where it is defined, in the same file or another one, because the field or constant could not be
    followed to its use)."""
    bench = next(s for s in benchmark.run() if s.name == name)
    for case in bench.cases:
        missed = {(f, n) for f, n, _ in case.fn}
        missed_rules = {r for _, _, r in case.fn}
        stray = [(f, n, r) for f, n, r in case.fp if (f, n) not in missed and r not in missed_rules]
        assert stray == [], f"{name}/{case.name}: reported where nothing is labelled: {stray}"


def test_published_counts_match_the_scanner():
    assert benchmark.main(["--check"]) == 0


def test_matching_requires_file_line_and_rule():
    r = benchmark.CaseResult("x", expected={("a.go", 3, "go-rsa-sign")},
                             predicted={("a.go", 4, "go-rsa-sign"), ("a.go", 3, "go-rsa-keygen")},
                             info_notes=0, seconds=0.0)  # fmt: skip
    assert not r.tp and len(r.fp) == 2 and len(r.fn) == 1
