"""The secret scan finds credentials in tracked files and ignores untracked ones."""

import importlib.util
import subprocess
import sys

from ..conftest import REPO_ROOT

spec = importlib.util.spec_from_file_location("scan_secrets", REPO_ROOT / "scripts" / "scan_secrets.py")
scan_secrets = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = scan_secrets
spec.loader.exec_module(scan_secrets)


def test_finds_tracked_credentials_only(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    # built at run time so this test file does not itself contain a credential-shaped string
    (tmp_path / "config.py").write_text('TOKEN = "' + "ghp_" + "A1b2" * 9 + '"\n')
    (tmp_path / "key.pem").write_text("-----BEGIN " + "PRIVATE KEY-----\nabc\n")
    (tmp_path / "fine.py").write_text('TOKEN = os.environ["KYBERLIFT_API_TOKEN"]\n')
    (tmp_path / "untracked.txt").write_text("sk-ant-" + "x" * 30 + "\n")
    subprocess.run(["git", "add", "config.py", "key.pem", "fine.py"], cwd=tmp_path, check=True)
    hits = scan_secrets.scan(tmp_path)
    assert hits == ["config.py:1: looks like a GitHub token", "key.pem:1: looks like a private key"]


def test_outside_git_scans_files_but_not_local_only_ones(tmp_path):
    (tmp_path / "app.py").write_text("KEY = '" + "AKIA" + "ABCDEFGHIJKLMNOP" + "'\n")
    for local in [".env", ".venv/lib/x.py", "apps/web/node_modules/m/i.js"]:
        f = tmp_path / local
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("sk-ant-" + "y" * 30 + "\n")
    assert scan_secrets.scan(tmp_path) == ["app.py:1: looks like a AWS access key id"]
