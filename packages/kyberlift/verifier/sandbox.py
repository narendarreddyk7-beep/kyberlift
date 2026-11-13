"""Runs build and test commands for untrusted source inside a locked-down container.

Verification compiles and runs the project's code, so for anything other than
Kyberlift's own fixtures every command goes through this module:

* a container runtime that does not share the host kernel directly (gVisor
  ``runsc`` or a Kata runtime); plain ``runc`` is refused and there is no
  setting that changes that;
* no network (loopback only), read-only root, read-only source, no
  capabilities, ``no-new-privileges``, an unprivileged user, an empty
  environment apart from the Go settings below;
* memory, CPU, process and wall-clock limits, and a cap on captured output;
* dependencies downloaded beforehand by a step that sees only ``go.mod`` and
  ``go.sum`` and never the project's code, then mounted read-only.

The image is never pulled implicitly: the operator provides it. See
docs/security/sandbox.md for what this does and does not protect against.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path

SANDBOX_UID = 65534  # "nobody": owns nothing on the host and nothing in the image
WORK, CACHE, MODCACHE, FETCH = "/work", "/cache", "/gomodcache", "/fetch"
TMP = "/tmp"  # noqa: S108 - a path inside the container, where it is a private size-capped tmpfs
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]*$")


class SandboxUnavailable(RuntimeError):
    """The sandbox cannot be used as configured. The message says why, for the report."""


def is_isolating_runtime(name: str, details: dict[str, object] | None) -> bool:
    """True for runtimes that put a second kernel boundary around the container.

    The registered name must say so and, when Docker reports a binary or shim for it,
    that must agree, so that ``runc`` registered under the name ``runsc`` is not accepted.
    """

    def marks(text: str) -> bool:
        base = text.rsplit("/", 1)[-1].lower()
        return "runsc" in base or "kata" in base

    if not marks(name):
        return False
    actual = [str(v) for k, v in (details or {}).items() if k in {"path", "runtimeType"} and v]
    return all(marks(a) for a in actual)


@dataclass(frozen=True)
class SandboxConfig:
    image: str
    runtime: str = "runsc"
    docker: str = "docker"
    memory_mb: int = 2048
    cpus: float = 2.0
    pids: int = 512
    step_timeout: int = 600
    cache_mb: int = 2048
    modules_mb: int = 2048
    tmp_mb: int = 1024
    max_output_bytes: int = 8 * 1024 * 1024
    module_proxy: str = "https://proxy.golang.org"
    fetch_network: str = "bridge"
    scratch_dir: Path | None = None  # must be visible to the Docker daemon (matters with Colima / Docker Desktop)
    # Not reachable from the environment, the CLI or the API: only tests construct it.
    allow_non_isolating_runtime_for_tests: bool = False

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> SandboxConfig | None:
        """The sandbox is off unless KYBERLIFT_SANDBOX_IMAGE names an image."""
        e = os.environ if env is None else env
        image = (e.get("KYBERLIFT_SANDBOX_IMAGE") or "").strip()
        if not image:
            return None

        def num(key: str, default: float, low: float, high: float) -> float:
            raw = (e.get(key) or "").strip()
            if not raw:
                return default
            try:
                value = float(raw)
            except ValueError as exc:
                raise SandboxUnavailable(f"{key} must be a number, not {raw!r}") from exc
            if not low <= value <= high:
                raise SandboxUnavailable(f"{key} must be between {low:g} and {high:g}")
            return value

        scratch = (e.get("KYBERLIFT_SANDBOX_SCRATCH") or "").strip()
        cfg = cls(
            image=image,
            runtime=(e.get("KYBERLIFT_SANDBOX_RUNTIME") or cls.runtime).strip(),
            docker=(e.get("KYBERLIFT_SANDBOX_DOCKER") or cls.docker).strip(),
            memory_mb=int(num("KYBERLIFT_SANDBOX_MEMORY_MB", cls.memory_mb, 256, 65536)),
            cpus=num("KYBERLIFT_SANDBOX_CPUS", cls.cpus, 0.25, 64),
            pids=int(num("KYBERLIFT_SANDBOX_PIDS", cls.pids, 64, 8192)),
            step_timeout=int(num("KYBERLIFT_SANDBOX_STEP_TIMEOUT", cls.step_timeout, 10, 7200)),
            module_proxy=(e.get("KYBERLIFT_SANDBOX_MODULE_PROXY") or cls.module_proxy).strip(),
            fetch_network=(e.get("KYBERLIFT_SANDBOX_FETCH_NETWORK") or cls.fetch_network).strip(),
            scratch_dir=Path(scratch).expanduser().resolve() if scratch else None,
        )
        cfg.validate()
        return cfg

    def validate(self) -> None:
        for label, value in (("image", self.image), ("runtime", self.runtime), ("network", self.fetch_network)):
            if not _NAME.match(value):
                raise SandboxUnavailable(f"the sandbox {label} name {value!r} is not valid")
        if self.fetch_network in {"host", "none"} or self.fetch_network.startswith("container:"):
            raise SandboxUnavailable("the dependency download needs its own network: not 'host', 'none' or a container")
        if not re.match(r"^(https://|file:///)[^\s,|]+$", self.module_proxy):
            raise SandboxUnavailable("the module proxy must be a single https:// or file:/// URL")


@dataclass(frozen=True)
class SandboxInfo:
    runtime: str
    image: str
    image_id: str
    docker_version: str
    go_version: str
    goos_goarch: str
    isolating: bool

    def describe(self, cfg: SandboxConfig) -> str:
        text = (
            f"Commands ran in a container (runtime {self.runtime}, image {self.image} {self.image_id[:19]}) with no "
            f"network except loopback, a read-only root and read-only source, no capabilities, user {SANDBOX_UID}, and "
            f"limits of {cfg.memory_mb} MB memory, {cfg.cpus:g} CPUs, {cfg.pids} processes and {cfg.step_timeout}s per "
            "step. Dependencies, if any, were downloaded beforehand by a step that saw only go.mod and go.sum."
        )
        if not self.isolating:
            text += " TEST MODE: this runtime shares the host kernel and must not be used for untrusted code."
        return text


class Sandbox:
    """One verification run: a private build cache and module cache, removed on close."""

    def __init__(self, cfg: SandboxConfig) -> None:
        cfg.validate()
        self.cfg = cfg
        self.info: SandboxInfo | None = None
        self._token = secrets.token_hex(6)
        self._cache = f"kyberlift-cache-{self._token}"
        self._modules = f"kyberlift-mod-{self._token}"
        self._volumes: list[str] = []
        self._holder: str | None = None
        self._has_modules = False
        self._n = 0

    # ---- lifecycle ------------------------------------------------------

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._holder:
            self._docker(["rm", "-f", self._holder], timeout=60)
            self._holder = None
        for name in self._volumes:
            self._docker(["volume", "rm", "-f", name], timeout=60)
        self._volumes.clear()

    def _docker(self, args: list[str], timeout: int = 60) -> tuple[int, str]:
        try:
            # Fixed program; the arguments are built in this module from validated settings; no shell.
            p = subprocess.run(  # noqa: S603
                [self.cfg.docker, *args], capture_output=True, text=True, timeout=timeout, check=False, env=_cli_env()
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return -1, str(exc)
        return p.returncode, (p.stdout + p.stderr).strip()

    def probe(self) -> SandboxInfo:
        """Check everything the sandbox needs and start it once. Raises SandboxUnavailable."""
        cfg = self.cfg
        if cfg.scratch_dir is not None:
            try:
                cfg.scratch_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise SandboxUnavailable(f"the scratch directory {cfg.scratch_dir} cannot be created") from exc
        if shutil.which(cfg.docker) is None:
            raise SandboxUnavailable(f"'{cfg.docker}' was not found on PATH")
        code, out = self._docker(["info", "--format", "{{json .ServerVersion}} {{json .Runtimes}}"])
        if code != 0:
            raise SandboxUnavailable(f"the Docker daemon cannot be reached ({_last_line(out)})")
        try:
            version_raw, runtimes_raw = out.splitlines()[-1].split(" ", 1)
            version, runtimes = json.loads(version_raw), json.loads(runtimes_raw) or {}
        except (ValueError, IndexError) as exc:
            raise SandboxUnavailable("the Docker daemon's answer could not be read") from exc
        if cfg.runtime not in runtimes:
            raise SandboxUnavailable(
                f"the container runtime '{cfg.runtime}' is not registered with Docker "
                f"(registered: {', '.join(sorted(runtimes)) or 'none'})"
            )
        isolating = is_isolating_runtime(cfg.runtime, runtimes.get(cfg.runtime))
        if not isolating and not cfg.allow_non_isolating_runtime_for_tests:
            raise SandboxUnavailable(
                f"the container runtime '{cfg.runtime}' shares the host kernel with the code it runs; "
                "Kyberlift only executes untrusted code under gVisor (runsc) or Kata Containers"
            )
        code, image_id = self._docker(["image", "inspect", "--format", "{{.Id}}", cfg.image])
        if code != 0 or not image_id.startswith("sha256:"):
            raise SandboxUnavailable(
                f"the sandbox image '{cfg.image}' is not present locally; it is never pulled for you"
            )
        for name, size in ((self._cache, cfg.cache_mb), (self._modules, cfg.modules_mb)):
            code, out = self._docker(
                ["volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt",
                 f"o=size={size}m,uid={SANDBOX_UID},gid={SANDBOX_UID},mode=0700,nosuid,nodev", name]
            )  # fmt: skip
            if code != 0:
                raise SandboxUnavailable(f"a scratch volume could not be created ({_last_line(out)})")
            self._volumes.append(name)
        # A tmpfs volume is emptied when its last user exits, so one idle container keeps both
        # mounted for the whole run. It runs gofmt waiting on standard input: no code, no network.
        self._holder = f"kyberlift-{self._token}-hold"
        code, out = self._docker(
            [*self._base_args(self._holder, "none"), "--detach", "--interactive",
             "--mount", f"type=volume,src={self._cache},dst={CACHE}",
             "--mount", f"type=volume,src={self._modules},dst={MODCACHE}",
             *self._env_args({}), cfg.image, "gofmt"], timeout=120,
        )  # fmt: skip
        if code != 0:
            raise SandboxUnavailable(f"the sandbox could not be started ({_last_line(out)})")
        with tempfile.TemporaryDirectory(prefix="kyberlift-probe-", dir=self.cfg.scratch_dir) as empty:
            _make_readable(Path(empty))
            code, out = self.run(["go", "env", "GOVERSION", "GOOS", "GOARCH"], Path(empty), timeout=120)
        parts = out.split()
        if code != 0 or len(parts) != 3 or not parts[0].startswith("go"):
            raise SandboxUnavailable(f"a test command did not run in the sandbox ({_last_line(out) or f'exit {code}'})")
        self.info = SandboxInfo(
            runtime=cfg.runtime, image=cfg.image, image_id=image_id, docker_version=str(version),
            go_version=parts[0], goos_goarch=f"{parts[1]}/{parts[2]}", isolating=isolating,
        )  # fmt: skip
        return self.info

    # ---- commands -------------------------------------------------------

    def _base_args(self, name: str, network: str) -> list[str]:
        c = self.cfg
        return [
            "run", "--rm", "--name", name, "--pull", "never", "--runtime", c.runtime, "--network", network,
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", f"{SANDBOX_UID}:{SANDBOX_UID}", *self._process_limit(),
            "--memory", f"{c.memory_mb}m", "--memory-swap", f"{c.memory_mb}m", "--cpus", f"{c.cpus:g}",
            "--ulimit", "core=0", "--ulimit", "nofile=4096:4096", "--log-driver", "none", "--hostname", "sandbox",
            "--tmpfs", f"{TMP}:rw,exec,nosuid,nodev,size={c.tmp_mb}m,mode=1777", "--entrypoint", "",
        ]  # fmt: skip

    def _process_limit(self) -> list[str]:
        """The cap on processes and threads, in the form the runtime actually enforces.

        runc counts the container's tasks in a host cgroup, so --pids-limit is the cap. gVisor and
        Kata run the code under their own kernel: there --pids-limit counts the runtime's own host
        tasks instead (measured in CI: 400 processes started under --pids-limit 128), and the cap
        that works inside is RLIMIT_NPROC, which that kernel counts per sandbox. The host limit is
        then kept as a wider backstop so that it does not starve the runtime itself. RLIMIT_NPROC is
        not used with runc, where it would count every process of this uid on the whole host.
        """
        pids = self.cfg.pids
        if is_isolating_runtime(self.cfg.runtime, None):
            return ["--pids-limit", str(pids * 8), "--ulimit", f"nproc={pids}:{pids}"]
        return ["--pids-limit", str(pids)]

    def _env_args(self, extra: dict[str, str]) -> list[str]:
        env = {
            "PATH": "/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin", "HOME": TMP, "TMPDIR": TMP,
            "GOCACHE": f"{CACHE}/go-build", "GOPATH": f"{CACHE}/gopath", "GOMODCACHE": MODCACHE,
            "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOTELEMETRY": "off", "GOVCS": "*:off",
            "GONOSUMDB": "", "GOPRIVATE": "", "GONOPROXY": "", "GOINSECURE": "", **extra,
        }  # fmt: skip
        out: list[str] = []
        for k, v in env.items():
            out += ["--env", f"{k}={v}"]
        return out

    def command(self, argv: list[str], cwd: Path) -> list[str]:
        """The exact ``docker`` arguments for one build or test command (no network)."""
        self._n += 1
        modules = f"type=volume,src={self._modules},dst={MODCACHE},readonly"
        return [
            *self._base_args(f"kyberlift-{self._token}-{self._n}", "none"),
            "--mount", f"type=bind,src={cwd},dst={WORK},readonly",
            "--mount", f"type=volume,src={self._cache},dst={CACHE}",
            "--mount", modules,
            "--workdir", WORK,
            *self._env_args({"GOFLAGS": "-mod=readonly -buildvcs=false", "GOPROXY": "off", "GOSUMDB": "off"}),
            self.cfg.image, *argv,
        ]  # fmt: skip

    def run(self, argv: list[str], cwd: Path, timeout: int | None = None) -> tuple[int, str]:
        """Run one command with ``cwd`` mounted read-only. Returns (exit code, combined output)."""
        _make_readable(cwd)
        return self._execute(self.command(argv, cwd), timeout or self.cfg.step_timeout)

    def fetch_modules(self, source: Path) -> tuple[bool, str]:
        """Download the modules named in go.mod. Only go.mod and go.sum are given to this step;
        it has network access and therefore never sees or runs the project's code."""
        gomod = source / "go.mod"
        if not gomod.is_file() or not _has_requirements(gomod):
            return True, "No external modules are required."
        cfg = self.cfg
        with tempfile.TemporaryDirectory(prefix="kyberlift-fetch-", dir=cfg.scratch_dir) as tmp:
            stage = Path(tmp)
            for name in ("go.mod", "go.sum"):
                src = source / name
                if src.is_file() and not src.is_symlink():
                    shutil.copyfile(src, stage / name)
            _make_readable(stage, writable=True)
            self._n += 1
            env = {"GOFLAGS": "-mod=mod", "GOPROXY": cfg.module_proxy}
            mounts = [
                "--mount", f"type=bind,src={stage},dst={FETCH}",
                "--mount", f"type=volume,src={self._modules},dst={MODCACHE}",
                "--mount", f"type=volume,src={self._cache},dst={CACHE}",
            ]  # fmt: skip
            if cfg.module_proxy.startswith("file:///"):
                local = cfg.module_proxy[len("file://") :]
                mounts += ["--mount", f"type=bind,src={local},dst={local},readonly"]
                env["GOSUMDB"] = "off"
            network = "none" if cfg.module_proxy.startswith("file:///") else cfg.fetch_network
            args = [*self._base_args(f"kyberlift-{self._token}-fetch", network), *mounts, "--workdir", FETCH,
                    *self._env_args(env), cfg.image, "go", "mod", "download"]  # fmt: skip
            code, out = self._execute(args, cfg.step_timeout)
        self._has_modules = code == 0
        return code == 0, out

    def _execute(self, args: list[str], timeout: int) -> tuple[int, str]:
        cfg = self.cfg
        name = args[args.index("--name") + 1]
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed program, arguments built above, no shell
                [cfg.docker, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                env=_cli_env(),
            )  # fmt: skip
        except OSError as exc:
            return -1, str(exc)
        chunks: list[bytes] = []
        state = {"size": 0, "flooded": False}

        def pump() -> None:
            assert proc.stdout is not None
            while True:
                data = proc.stdout.read1(65536)  # type: ignore[attr-defined]
                if not data:
                    return
                state["size"] += len(data)
                if state["size"] > cfg.max_output_bytes:
                    state["flooded"] = True
                    self._docker(["kill", name], timeout=30)
                    return
                chunks.append(data)

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        deadline = time.monotonic() + timeout
        timed_out = False
        while proc.poll() is None:
            if time.monotonic() > deadline:
                timed_out = True
                self._docker(["kill", name], timeout=30)
                break
            if state["flooded"]:
                break
            time.sleep(0.05)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        reader.join(10)
        if proc.stdout is not None:
            proc.stdout.close()
        self._docker(["rm", "-f", name], timeout=30)  # normally already gone (--rm)
        out = b"".join(chunks).decode("utf-8", "replace")
        if timed_out:
            return -1, out + f"\ntimed out after {timeout}s; the sandbox was stopped"
        if state["flooded"]:
            return -1, out[-4000:] + f"\noutput exceeded {cfg.max_output_bytes} bytes; the sandbox was stopped"
        return proc.returncode, out


def _cli_env() -> dict[str, str]:
    """The docker client needs to find the daemon and its own config, nothing else."""
    keep = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
            "XDG_RUNTIME_DIR", "SystemRoot")  # fmt: skip
    return {k: os.environ[k] for k in keep if k in os.environ}


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines[-1][:300] if lines else ""


def _has_requirements(gomod: Path) -> bool:
    try:
        text = gomod.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True
    text = re.sub(r"//[^\n]*", "", text)
    return bool(re.search(r"^\s*require\b", text, re.MULTILINE))


def _make_readable(root: Path, *, writable: bool = False) -> None:
    """Let the sandbox user read a private copy. The copy holds no credential-like files
    (the workspace filter removed them) and lives only for the run."""
    extra_dir = 0o777 if writable else 0o755
    extra_file = 0o666 if writable else 0o644
    parent = root.parent
    if parent.name.startswith("kyberlift-"):
        # Search permission only (no listing): the sandbox user must be able to reach the copy inside.
        os.chmod(parent, stat.S_IMODE(parent.stat().st_mode) | 0o011)  # noqa: S103
    os.chmod(root, extra_dir)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, extra_dir)
        for f in filenames:
            p = os.path.join(dirpath, f)
            if os.path.islink(p):
                continue
            mode = os.stat(p).st_mode
            os.chmod(p, extra_file | (0o111 if mode & stat.S_IXUSR else 0))


def with_test_runtime(cfg: SandboxConfig, runtime: str = "runc") -> SandboxConfig:
    """For Kyberlift's own tests only: exercise the hardening flags on a host without gVisor."""
    return replace(cfg, runtime=runtime, allow_non_isolating_runtime_for_tests=True)
