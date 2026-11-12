"""The documented end-to-end demo runs and produces every artifact it promises."""

import json
import shutil
import subprocess

import pytest

from ..conftest import REPO_ROOT

DEMO = REPO_ROOT / "scripts" / "demo.sh"


@pytest.mark.skipif(shutil.which("go") is None, reason="needs the Go toolchain")
def test_demo_script(tmp_path):
    out = tmp_path / "demo"
    r = subprocess.run(["bash", str(DEMO), str(out)], capture_output=True, text=True, timeout=600, check=False)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    for name in ["findings.json", "cbom.cdx.json", "report.md", "graph.json", "plan.json", "evidence.json",
                 "patch/patch.diff", "patch/rollback.diff", "patch/patch.json"]:  # fmt: skip
        assert (out / name).is_file(), name
    assert json.loads((out / "evidence.json").read_text())["status"] == "PASSED"
    assert "verification status: PASSED" in r.stdout
    assert not (REPO_ROOT / "examples" / "go" / "classical-tls" / "kyberlift_pq_readiness_test.go").exists()


def test_demo_refuses_dangerous_output_directories():
    r = subprocess.run(["bash", str(DEMO), str(REPO_ROOT)], capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 2 and "Refusing" in r.stderr
