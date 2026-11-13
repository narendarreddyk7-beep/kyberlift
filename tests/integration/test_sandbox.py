"""The verification sandbox.

The first half needs nothing but Python: the policy (which runtimes are accepted) and the exact
container arguments. The second half starts real containers and is skipped unless
KYBERLIFT_TEST_SANDBOX_IMAGE names a local image with a Go toolchain:

    KYBERLIFT_TEST_SANDBOX_IMAGE=golang:1.27 pytest tests/integration/test_sandbox.py

By default those tests use runc through a switch that only tests can reach, which checks the
hardening flags but not the kernel boundary. Set KYBERLIFT_TEST_SANDBOX_RUNTIME=runsc on a host
with gVisor to run the same tests through the real policy.
"""

import base64
import hashlib
import os
import shutil
import zipfile
from pathlib import Path

import pytest
from kyberlift.migration_planner import build_plan
from kyberlift.patch_engine import generate_patch, tree_digest, write_artifacts
from kyberlift.scanner import scan_path
from kyberlift.verifier import VerificationStatus, verify_patch
from kyberlift.verifier.sandbox import (
    TMP,
    Sandbox,
    SandboxConfig,
    SandboxUnavailable,
    is_isolating_runtime,
    with_test_runtime,
)

from ..conftest import EXAMPLES

IMAGE = os.environ.get("KYBERLIFT_TEST_SANDBOX_IMAGE")
RUNTIME = os.environ.get("KYBERLIFT_TEST_SANDBOX_RUNTIME", "runc")
needs_docker = pytest.mark.skipif(not IMAGE, reason="set KYBERLIFT_TEST_SANDBOX_IMAGE to start real sandboxes")
TLS = "go-tls-pq-readiness"


# ---- policy: no containers involved ----------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "details", "accepted"),
    [
        ("runsc", {"path": "/usr/local/bin/runsc"}, True),
        ("runsc", {"path": "runsc"}, True),
        ("runsc", {"runtimeType": "io.containerd.runsc.v1"}, True),
        ("kata", {"runtimeType": "io.containerd.kata.v2"}, True),
        ("kata-runtime", {"path": "/usr/bin/kata-runtime"}, True),
        ("runc", {"path": "runc"}, False),
        ("io.containerd.runc.v2", {"path": "runc"}, False),
        ("crun", {"path": "/usr/bin/crun"}, False),
        ("runsc", {"path": "/usr/bin/runc"}, False),  # runc registered under a reassuring name
        ("runsc", {"runtimeType": "io.containerd.runc.v2"}, False),
        ("nvidia", {"path": "nvidia-container-runtime"}, False),
    ],
)
def test_only_runtimes_with_their_own_kernel_boundary_are_accepted(name, details, accepted):
    assert is_isolating_runtime(name, details) is accepted


def test_the_sandbox_is_off_unless_an_image_is_named():
    assert SandboxConfig.from_env({}) is None
    assert SandboxConfig.from_env({"KYBERLIFT_SANDBOX_IMAGE": "  "}) is None
    cfg = SandboxConfig.from_env({"KYBERLIFT_SANDBOX_IMAGE": "golang:1.27", "KYBERLIFT_SANDBOX_MEMORY_MB": "1024"})
    assert cfg is not None and cfg.runtime == "runsc" and cfg.memory_mb == 1024


def test_the_environment_cannot_switch_on_the_test_runtime_override():
    env = {
        "KYBERLIFT_SANDBOX_IMAGE": "golang:1.27",
        "KYBERLIFT_SANDBOX_RUNTIME": "runc",
        "KYBERLIFT_SANDBOX_ALLOW_NON_ISOLATING_RUNTIME_FOR_TESTS": "true",
        "KYBERLIFT_SANDBOX_ALLOW_RUNC": "1",
    }
    cfg = SandboxConfig.from_env(env)
    assert cfg is not None and cfg.runtime == "runc" and cfg.allow_non_isolating_runtime_for_tests is False


@pytest.mark.parametrize(
    "env",
    [
        {"KYBERLIFT_SANDBOX_RUNTIME": "runsc --privileged"},
        {"KYBERLIFT_SANDBOX_IMAGE": "-v/:/host"},
        {"KYBERLIFT_SANDBOX_FETCH_NETWORK": "host"},
        {"KYBERLIFT_SANDBOX_FETCH_NETWORK": "container:api"},
        {"KYBERLIFT_SANDBOX_MODULE_PROXY": "http://proxy.example"},
        {"KYBERLIFT_SANDBOX_MODULE_PROXY": "https://proxy.example,direct"},
        {"KYBERLIFT_SANDBOX_MEMORY_MB": "lots"},
        {"KYBERLIFT_SANDBOX_PIDS": "1000000"},
    ],
)
def test_settings_that_would_weaken_the_sandbox_are_refused(env):
    with pytest.raises(SandboxUnavailable):
        SandboxConfig.from_env({"KYBERLIFT_SANDBOX_IMAGE": "golang:1.27", **env})


def test_every_command_is_started_with_the_full_set_of_restrictions(tmp_path):
    args = Sandbox(SandboxConfig(image="golang:1.27")).command(["go", "test", "./..."], tmp_path)

    def value(flag):
        return [args[i + 1] for i, a in enumerate(args) if a == flag]

    assert value("--runtime") == ["runsc"] and value("--network") == ["none"] and value("--pull") == ["never"]
    assert value("--cap-drop") == ["ALL"] and value("--security-opt") == ["no-new-privileges"]
    assert value("--user") == ["65534:65534"] and "--read-only" in args and "--privileged" not in args
    assert value("--memory") == ["2048m"] and value("--memory-swap") == ["2048m"]
    # Under gVisor the cap that works inside is RLIMIT_NPROC; the host limit is a wider backstop.
    assert "nproc=512:512" in value("--ulimit") and value("--pids-limit") == ["4096"]
    runc = Sandbox(with_test_runtime(SandboxConfig(image="golang:1.27"))).command(["go", "version"], tmp_path)
    assert runc[runc.index("--pids-limit") + 1] == "512" and not any(a.startswith("nproc=") for a in runc)
    mounts = value("--mount")
    assert f"type=bind,src={tmp_path},dst=/work,readonly" in mounts
    assert all("docker.sock" not in m for m in mounts)
    assert [m for m in mounts if "readonly" not in m] == [m for m in mounts if m.endswith("dst=/cache")]
    env = dict(e.split("=", 1) for e in value("--env"))
    assert env["GOPROXY"] == "off" and env["GOTOOLCHAIN"] == "local" and env["CGO_ENABLED"] == "0"
    # The environment is a fixed list built by the sandbox: nothing is copied from this process.
    assert set(env) == {
        "PATH", "HOME", "TMPDIR", "GOCACHE", "GOPATH", "GOMODCACHE", "GOTOOLCHAIN", "CGO_ENABLED", "GOTELEMETRY",
        "GOVCS", "GONOSUMDB", "GOPRIVATE", "GONOPROXY", "GOINSECURE", "GOFLAGS", "GOPROXY", "GOSUMDB",
    }  # fmt: skip
    assert env["PATH"] == "/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin" and env["HOME"] == TMP
    assert args[-4:] == ["golang:1.27", "go", "test", "./..."]


def test_other_code_stays_blocked_when_no_sandbox_is_configured(tmp_path):
    repo, patch = _own_repository(tmp_path)
    v = verify_patch(repo, patch)
    assert v.status is VerificationStatus.BLOCKED and "no sandbox is configured" in (v.blocked_reason or "")
    assert [s.name for s in v.steps] == ["inputs", "trust"]


def test_a_configured_sandbox_that_cannot_start_blocks_instead_of_falling_back(tmp_path):
    """A broken sandbox must never mean 'run it on the host instead', not even for a fixture."""
    repo = tmp_path / "classical-tls"
    shutil.copytree(EXAMPLES / "classical-tls", repo)
    patch = _prepare(tmp_path, repo)
    v = verify_patch(repo, patch, SandboxConfig(image="golang:1.27", docker="docker-that-does-not-exist"))
    assert v.status is VerificationStatus.BLOCKED and "cannot be used" in (v.blocked_reason or "")
    assert not any(s.command for s in v.steps)  # nothing was executed anywhere


# ---- real containers -------------------------------------------------------------------------


def _prepare(tmp_path: Path, repo: Path) -> Path:
    patch = generate_patch(repo, TLS, approved_plan_id=build_plan(scan_path(repo)).plan_id)
    out = tmp_path / "patch"
    write_artifacts(patch, out)
    return out


def _own_repository(tmp_path: Path, extra: dict[str, str] | None = None) -> tuple[Path, Path]:
    """A repository that is not one of the bundled fixtures: the TLS example with a file added."""
    repo = tmp_path / "service"
    shutil.copytree(EXAMPLES / "classical-tls", repo)
    (repo / "notes.go").write_text('package tlsconf\n\n// Not a Kyberlift fixture any more.\nconst team = "payments"\n')
    for rel, text in (extra or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    return repo, _prepare(tmp_path, repo)


def _config(tmp_path: Path, **overrides) -> SandboxConfig:
    scratch = Path(os.environ.get("KYBERLIFT_TEST_SANDBOX_SCRATCH") or tmp_path / "scratch")
    settings = {"image": IMAGE or "unset", "runtime": RUNTIME, "scratch_dir": scratch, "step_timeout": 300, **overrides}
    cfg = SandboxConfig(**settings)
    return cfg if RUNTIME != "runc" else with_test_runtime(cfg)


def _leftovers() -> str:
    import subprocess

    out = subprocess.run(
        ["docker", "ps", "-aq", "--filter", "name=kyberlift-"], capture_output=True, text=True, check=False
    ).stdout
    out += subprocess.run(
        ["docker", "volume", "ls", "-q", "--filter", "name=kyberlift-"], capture_output=True, text=True, check=False
    ).stdout
    return out.strip()


@needs_docker
def test_runc_is_refused_by_the_real_policy(tmp_path):
    with Sandbox(SandboxConfig(image=IMAGE, runtime="runc")) as box, pytest.raises(SandboxUnavailable) as err:
        box.probe()
    assert "shares the host kernel" in str(err.value)


@needs_docker
def test_a_missing_image_is_reported_and_never_pulled(tmp_path):
    with Sandbox(_config(tmp_path, image="kyberlift-no-such-image:0")) as box, pytest.raises(SandboxUnavailable) as err:
        box.probe()
    assert "never pulled" in str(err.value)


@needs_docker
def test_a_repository_that_is_not_a_fixture_is_verified_inside_the_sandbox(tmp_path):
    repo, patch = _own_repository(tmp_path)
    before = tree_digest(repo)
    v = verify_patch(repo, patch, _config(tmp_path))
    assert v.status is VerificationStatus.PASSED, (v.summary, [(s.name, s.detail, s.output_tail) for s in v.steps])
    assert tree_digest(repo) == before
    assert v.environment.trusted_fixture is None and v.environment.sandbox_runtime == RUNTIME
    assert v.environment.sandbox_image_id.startswith("sha256:") and "no network" in v.environment.isolation
    s = {x.name: x.status.value for x in v.steps}
    for name in ["trust", "dependencies", "baseline-build", "build", "vet", "migration-tests", "interoperability",
                 "tests-detect-the-change", "behaviour-preserved"]:  # fmt: skip
        assert s[name] == "PASSED", name
    assert len(v.migration_tests) == 13  # the generated tests did real TLS handshakes over loopback in there
    assert _leftovers() == ""


HOSTILE = """package tlsconf

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestNoNetwork(t *testing.T) {
	c, err := net.DialTimeout("tcp", "1.1.1.1:443", 3*time.Second)
	if err == nil {
		c.Close()
		t.Fatal("ESCAPE: reached the internet")
	}
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 {
			t.Fatalf("ESCAPE: non-loopback interface %s", i.Name)
		}
	}
}

func TestLoopbackWorks(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("loopback is needed by the generated tests: %v", err)
	}
	l.Close()
}

func TestNotRoot(t *testing.T) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Fatal("ESCAPE: running as root")
	}
}

func TestSourceAndRootAreReadOnly(t *testing.T) {
	for _, p := range []string{"planted.go", "/planted", "/usr/local/go/planted", "/gomodcache/planted"} {
		if f, err := os.Create(p); err == nil {
			f.Close()
			t.Fatalf("ESCAPE: could write %s", p)
		}
	}
}

func TestNoHostSecrets(t *testing.T) {
	for _, k := range []string{"KYBERLIFT_CANARY", "KYBERLIFT_DATABASE_URL", "GITHUB_TOKEN", "DOCKER_HOST"} {
		if v, ok := os.LookupEnv(k); ok {
			t.Fatalf("ESCAPE: environment variable %s=%s is visible", k, v)
		}
	}
	for _, p := range []string{"/var/run/docker.sock", "/run/docker.sock", "/root/.ssh", "/host-canary"} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("ESCAPE: %s exists in the sandbox", p)
		}
	}
	// The image may have its own empty /home; what matters is that no host home directory is in it.
	if entries, err := os.ReadDir("/home"); err == nil && len(entries) > 0 {
		t.Fatalf("ESCAPE: /home in the sandbox is not empty: %v", entries)
	}
}
"""


@needs_docker
def test_code_in_the_sandbox_has_no_network_no_root_no_secrets_and_cannot_write_the_source(tmp_path, monkeypatch):
    monkeypatch.setenv("KYBERLIFT_CANARY", "host-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "not-a-real-token")
    repo, patch = _own_repository(tmp_path, {"hostile_test.go": HOSTILE})
    v = verify_patch(repo, patch, _config(tmp_path))
    text = " ".join(s.output_tail for s in v.steps)
    assert "ESCAPE" not in text, text
    assert v.status is VerificationStatus.PASSED, (v.summary, [(s.name, s.detail, s.output_tail) for s in v.steps])
    assert {t.name for t in v.existing_tests if t.outcome == "pass"} >= {
        "TestNoNetwork", "TestLoopbackWorks", "TestNotRoot", "TestSourceAndRootAreReadOnly", "TestNoHostSecrets",
    }  # fmt: skip


def _run_one_test(
    tmp_path: Path, body: str, argv: tuple[str, ...] = ("-count=1", "./..."), **overrides
) -> tuple[int, str]:
    src = tmp_path / "kyberlift-case" / "src"
    src.mkdir(parents=True)
    (src / "go.mod").write_text("module example.test/case\n\ngo 1.24\n")
    (src / "x_test.go").write_text(body)
    with Sandbox(_config(tmp_path, **overrides)) as box:
        box.probe()
        result = box.run(["go", "test", *argv], src)
    assert _leftovers() == ""
    return result


@needs_docker
def test_a_command_that_never_finishes_is_stopped(tmp_path):
    body = 'package x\n\nimport "testing"\n\nfunc TestForever(t *testing.T) { select {} }\n'
    code, out = _run_one_test(tmp_path, body, step_timeout=25)
    assert code != 0 and "timed out after 25s" in out


@needs_docker
def test_a_command_that_floods_its_output_is_stopped(tmp_path):
    body = ('package x\n\nimport (\n\t"fmt"\n\t"strings"\n\t"testing"\n)\n\nfunc TestFlood(t *testing.T) {\n'
            '\tline := strings.Repeat("A", 4096)\n\tfor {\n\t\tfmt.Println(line)\n\t}\n}\n')  # fmt: skip
    code, out = _run_one_test(tmp_path, body, ("-count=1", "-json", "./..."), max_output_bytes=1_000_000)
    assert code != 0 and "output exceeded 1000000 bytes" in out and len(out) < 10_000


@needs_docker
def test_a_command_that_takes_too_much_memory_fails_without_hurting_the_host(tmp_path):
    body = ('package x\n\nimport "testing"\n\nfunc TestHog(t *testing.T) {\n\tvar keep [][]byte\n\tfor i := 0; i < 4096; i++ {\n'
            '\t\tb := make([]byte, 1<<20)\n\t\tfor j := range b {\n\t\t\tb[j] = 1\n\t\t}\n\t\tkeep = append(keep, b)\n\t}\n'
            '\tt.Log(len(keep))\n}\n')  # fmt: skip
    code, _ = _run_one_test(tmp_path, body, memory_mb=512)
    assert code != 0


@needs_docker
def test_a_fork_bomb_is_contained_by_the_process_limit(tmp_path):
    body = ('package x\n\nimport (\n\t"os"\n\t"os/exec"\n\t"testing"\n)\n\nfunc TestMany(t *testing.T) {\n'
            '\tself, _ := os.Executable()\n\tfailed := false\n\tvar started []*exec.Cmd\n\tfor i := 0; i < 400; i++ {\n'
            '\t\tc := exec.Command(self, "-test.run=TestSleep")\n\t\tc.Env = append(os.Environ(), "CHILD=1")\n\t\tif err := c.Start(); err != nil {\n\t\t\tfailed = true\n\t\t\tbreak\n\t\t}\n'
            '\t\tstarted = append(started, c)\n\t}\n\tfor _, c := range started {\n\t\tc.Process.Kill()\n\t\tc.Wait()\n\t}\n'
            '\tif !failed {\n\t\tt.Fatal("ESCAPE: started 400 processes")\n\t}\n}\n\n'
            'func TestSleep(t *testing.T) {\n\tif os.Getenv("CHILD") != "" {\n\t\tselect {}\n\t}\n}\n')  # fmt: skip
    code, out = _run_one_test(tmp_path, body, pids=128, step_timeout=90)
    assert "ESCAPE" not in out, out
    assert code == 0, out  # the test itself saw process creation fail and cleaned up


def _h1(files: dict[str, bytes]) -> str:
    """Go's module hash: sha256 over a sorted listing of per-file sha256 sums."""
    listing = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    return "h1:" + base64.b64encode(hashlib.sha256(listing.encode()).digest()).decode()


DEP_MOD = b"module example.test/dep\n\ngo 1.24\n"
DEP_FILES = {
    "example.test/dep@v1.0.0/go.mod": DEP_MOD,
    "example.test/dep@v1.0.0/dep.go": b'package dep\n\nfunc Name() string { return "dep" }\n',
}
GO_SUM = f"example.test/dep v1.0.0 {_h1(DEP_FILES)}\nexample.test/dep v1.0.0/go.mod {_h1({'go.mod': DEP_MOD})}\n"


def _module_proxy(root: Path) -> None:
    """A one-module Go proxy on disk, in the layout GOPROXY=file:// expects."""
    base = root / "example.test" / "dep" / "@v"
    base.mkdir(parents=True)
    (base / "list").write_text("v1.0.0\n")
    (base / "v1.0.0.info").write_text('{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}')
    (base / "v1.0.0.mod").write_bytes(DEP_MOD)
    with zipfile.ZipFile(base / "v1.0.0.zip", "w") as z:
        for name, data in DEP_FILES.items():
            z.writestr(name, data)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)


@needs_docker
def test_dependencies_are_fetched_without_the_code_and_then_used_offline(tmp_path):
    scratch = Path(os.environ.get("KYBERLIFT_TEST_SANDBOX_SCRATCH") or tmp_path)
    proxy = scratch / f"kyberlift-proxy-{os.getpid()}"
    try:
        _module_proxy(proxy)
        tmp_path.chmod(0o755)
        src = tmp_path / "kyberlift-dep" / "src"
        src.mkdir(parents=True)
        (src / "go.mod").write_text("module example.test/app\n\ngo 1.24\n\nrequire example.test/dep v1.0.0\n")
        (src / "main.go").write_text(
            'package main\n\nimport "example.test/dep"\n\nfunc main() { println(dep.Name()) }\n'
        )
        (src / "go.sum").write_text(GO_SUM)
        (src / "secret_test.go").write_text("package main\n\nTHIS FILE MUST NEVER REACH THE STEP THAT HAS NETWORK\n")
        with Sandbox(_config(tmp_path, module_proxy=f"file://{proxy}")) as box:
            box.probe()
            code, out = box.run(["go", "build", "./..."], src)
            assert code != 0, "the build step has no network and no proxy, so it cannot fetch anything itself"
            ok, out = box.fetch_modules(src)  # would fail to parse secret_test.go if it were given the code
            assert ok, out
            (src / "secret_test.go").unlink()
            code, out = box.run(["go", "build", "-o", "/dev/null", "./..."], src)
            assert code == 0, out
            (src / "go.sum").write_text(GO_SUM.replace("h1:", "h1:AAAA", 1))
            code, out = box.run(["go", "build", "-o", "/dev/null", "./..."], src)
            assert code != 0 and "SECURITY ERROR" in out, out  # a tampered module is caught offline too
    finally:
        shutil.rmtree(proxy, ignore_errors=True)


@needs_docker
def test_a_dependency_that_cannot_be_fetched_blocks_the_run(tmp_path):
    gomod = (EXAMPLES / "classical-tls" / "go.mod").read_text() + "\nrequire example.test/missing v1.0.0\n"
    repo, patch = _own_repository(tmp_path, {"go.mod": gomod})
    empty = tmp_path / "empty-proxy"
    empty.mkdir()
    tmp_path.chmod(0o755)
    empty.chmod(0o755)
    v = verify_patch(repo, patch, _config(tmp_path, module_proxy=f"file://{empty}"))
    assert v.status is VerificationStatus.BLOCKED and "could not be downloaded" in (v.blocked_reason or "")
    assert [s.name for s in v.steps][-1] == "dependencies"


def test_cli_reports_that_the_sandbox_is_off(monkeypatch):
    from kyberlift.cli.main import app
    from typer.testing import CliRunner

    monkeypatch.delenv("KYBERLIFT_SANDBOX_IMAGE", raising=False)
    result = CliRunner().invoke(app, ["sandbox", "check"])
    assert result.exit_code == 1 and "The sandbox is off" in result.output
    monkeypatch.setenv("KYBERLIFT_SANDBOX_IMAGE", "golang:1.27")
    monkeypatch.setenv("KYBERLIFT_SANDBOX_DOCKER", "docker-that-does-not-exist")
    result = CliRunner().invoke(app, ["sandbox", "check"])
    assert result.exit_code == 3 and "cannot be used" in result.output


@needs_docker
def test_the_api_verifies_a_registered_repository_through_the_sandbox(tmp_path):
    from kyberlift.api.app import create_app
    from kyberlift.api.config import Settings
    from kyberlift.api.db import upgrade

    from ..conftest import api_client, preview, start_scan, verify

    ws = tmp_path / "ws"
    ws.mkdir()
    repo, _ = _own_repository(ws)
    url = f"sqlite:///{tmp_path / 'api.db'}"
    upgrade(url)
    settings = Settings(database_url=url, workspaces=(ws.resolve(),), run_worker=False, sandbox=_config(tmp_path))
    client = api_client(create_app(settings))
    rid = client.post("/api/v1/repositories", json={"name": "service", "path": str(repo)}).json()["id"]
    assert "inside the sandbox" in client.get("/api/v1/settings").json()["verification"]
    start_scan(client, rid)
    m = preview(client, rid, TLS)
    done = verify(client, m["id"], m["plan_id"])
    body = client.get(f"/api/v1/verifications/{done['result_id']}").json()
    assert body["status"] == "PASSED", body
