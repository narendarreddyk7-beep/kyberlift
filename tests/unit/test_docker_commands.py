"""The docker run commands people copy must give the container a writable home and /tmp."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLACES = ["README.md", "site/index.html", "docs/deployment.md", ".github/workflows/release.yml"]


def test_every_tmpfs_mount_is_world_writable_like_compose():
    # Without mode=1777 Docker mounts the tmpfs owned by root, the image's non-root user cannot
    # create Go's build cache, and every verification is blocked.
    mounts = []
    for name in PLACES:
        path = ROOT / name
        if path.is_file():
            mounts += [(name, m) for m in re.findall(r"--tmpfs\s+(\S+)", path.read_text())]
    assert {m.split(":")[0] for _, m in mounts} >= {"/tmp", "/home/kyberlift"}  # noqa: S108 - container paths
    for name, mount in mounts:
        assert "mode=1777" in mount and "exec" in mount.split(":", 1)[1].split(","), (name, mount)
    compose = (ROOT / "docker-compose.yml").read_text()
    assert compose.count("mode=1777") >= 2
