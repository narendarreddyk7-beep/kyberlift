"""Every detection number published in the README and on the website is recomputed from the
benchmark here, so a change in the scanner cannot leave an old figure behind."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]


def _benchmark():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("benchmark", ROOT / "scripts" / "benchmark.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["benchmark"] = module
    spec.loader.exec_module(module)
    return module


def _measured() -> dict[str, tuple[int, int, int]]:
    return {s.name: s.totals() for s in _benchmark().run()}


def _p(tp: int, fp: int) -> str:
    return f"{tp / (tp + fp):.2f}" if tp + fp else "-"


def _r(tp: int, fn: int) -> str:
    return f"{tp / (tp + fn):.2f}" if tp + fn else "-"


def test_readme_and_website_match_the_benchmark():
    m = _measured()
    readme = (ROOT / "README.md").read_text()
    site = (ROOT / "site" / "index.html").read_text()

    repositories = sum(len(s.cases) for s in _benchmark().run())
    assert f"{repositories} small labelled repositories" in readme

    fp = {lang: sum(m[s][1] for s in sets) for lang, sets in
          {"Go": ["held-out", "regression", "fixtures"], "Python": ["python-held-out", "python"],
           "Java": ["java-held-out", "java"]}.items()}  # fmt: skip
    total = sum(fp.values())
    assert f"**{WORDS[total]} false alarm{'s' if total != 1 else ''}**" in readme
    parts = ", ".join(f"{WORDS[n]} in {lang}" for lang, n in fp.items() if n)
    assert f"({parts})" in readme

    held_out = {"Go": "held-out", "Python": "python-held-out", "Java": "java-held-out"}
    for lang, name in held_out.items():
        tp, fpos, fn = m[name]
        recall_pct = f"**{round(100 * tp / (tp + fn))}%**"
        assert recall_pct in readme, (lang, recall_pct)
        row = re.search(rf"<tr><td>{lang}</td>.*?</tr>", site)
        assert row, lang
        cells = re.findall(r'<td class="num">([^<]+)</td>', row.group(0))
        assert cells == [_p(tp, fpos), _r(tp, fn)], (lang, cells)
