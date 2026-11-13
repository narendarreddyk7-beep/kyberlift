# The verification sandbox

Verifying a migration means compiling the project and running its tests, and `go test` runs
whatever the repository contains. Kyberlift therefore executes code in exactly two situations:

| Source | Where commands run |
|---|---|
| One of Kyberlift's own examples, byte for byte (`examples/go`) | directly on the machine, when no sandbox is configured |
| Anything else | only inside the sandbox described here; without it the run is `BLOCKED` |

When a sandbox is configured, everything runs in it, the examples included. If a configured
sandbox cannot start, the run is `BLOCKED`; Kyberlift never falls back to running on the host.

**Status.** The hardening below is exercised by `tests/integration/test_sandbox.py` with real
containers, including tests in which the code under verification tries to reach the network, write
outside its scratch space, read host secrets, run for ever, flood its output, exhaust memory and
start hundreds of processes. CI runs all 36 on every push, twice: under gVisor through the real
policy (job `sandbox-gvisor`, required) and under `runc` through a switch only tests can reach (job
`sandbox`). Both passed on GitHub's Linux runners on 2026-11-13. The first gVisor run found one real
gap, an unenforced process limit, which was fixed by setting `RLIMIT_NPROC`. What that does not
cover: Kata Containers (accepted by the policy, never run), macOS hosts, downloads from the public
Go proxy, and any attack the tests do not try. Kyberlift has had no external security review.

## What a command gets

| Property | How |
|---|---|
| Second kernel boundary | The container runtime must be gVisor (`runsc`) or Kata Containers. `runc`, `crun` and anything else that shares the host kernel are refused, and no setting changes that. The name alone is not trusted: the binary or shim Docker reports for it must agree. |
| No network | `--network none`: loopback only, which the generated TLS tests need. |
| No host files or secrets | Fresh container from the image; the only host directory mounted is a filtered copy of the source (no `.git`, no symlinks, no credential-like files), read-only. The environment is built from scratch; nothing is inherited from Kyberlift's process. |
| Read-only everything | Read-only root, read-only source, read-only module cache. Writable: `/tmp` and the build cache, both size-capped memory filesystems. |
| No privileges | User 65534, all capabilities dropped, `no-new-privileges`, Docker's default seccomp profile. |
| Limits | Memory (no swap), CPUs, process count, wall-clock time per step, and a cap on captured output. Exceeding the time or output cap stops the container. Under gVisor and Kata the process cap is set as `RLIMIT_NPROC`, because `--pids-limit` there counts the runtime's own host tasks, not the processes inside. |
| Nothing left behind | Containers and scratch volumes are removed when the run ends, pass or fail. |
| No implicit downloads | The image is never pulled for you (`--pull never`). |

## Dependencies

The build and test steps have no network, so modules are downloaded first by a separate step that
is given **only `go.mod` and `go.sum`** — never the project's code — with `GOPROXY` set to one
proxy (default `https://proxy.golang.org`, no `direct` fallback, version-control fetches disabled).
The result is mounted read-only. Go still checks every module against `go.sum` offline, so a
tampered download fails the build. If the download fails, the run is `BLOCKED`.

## Turning it on

1. Install gVisor on the machine that runs Docker, from its package repository, and register it
   (`runsc install`, restart Docker). See https://gvisor.dev/docs/user_guide/install/. This is a
   system-wide change.
2. Pull a Go toolchain image yourself, ideally pinned by digest: `docker pull golang:1.27`.
3. Set `KYBERLIFT_SANDBOX_IMAGE=golang:1.27` and run `kyberlift sandbox check`. It starts the
   sandbox once, runs no project code, and says exactly what is missing if it cannot.

| Setting | Default | Meaning |
|---|---|---|
| `KYBERLIFT_SANDBOX_IMAGE` | unset (sandbox off) | Local image with a Go toolchain on `PATH` |
| `KYBERLIFT_SANDBOX_RUNTIME` | `runsc` | Must be a gVisor or Kata runtime registered with Docker |
| `KYBERLIFT_SANDBOX_MEMORY_MB` / `_CPUS` / `_PIDS` | 2048 / 2 / 512 | Per-command limits |
| `KYBERLIFT_SANDBOX_STEP_TIMEOUT` | 600 | Seconds per command |
| `KYBERLIFT_SANDBOX_MODULE_PROXY` | `https://proxy.golang.org` | One `https://` proxy, or `file:///` for a mirror on disk (then no network at all) |
| `KYBERLIFT_SANDBOX_FETCH_NETWORK` | `bridge` | Docker network for the download step; point it at a network whose egress you firewall |
| `KYBERLIFT_SANDBOX_DOCKER` | `docker` | The client program. Whatever you name here is trusted to honour the restrictions it is given |
| `KYBERLIFT_SANDBOX_SCRATCH` | system temp | Where source copies are made. Must be a directory the Docker daemon can see (with Colima or Docker Desktop: somewhere under your home directory) |

**macOS.** Docker runs inside a Linux virtual machine there (Colima, Docker Desktop), and gVisor
has to be installed inside that machine. This has not been tried with Kyberlift.

## Keeping Docker away from the API

Access to the Docker daemon is equivalent to root on its host. Run the sandbox from a separate
worker so that the process answering HTTP requests never has it:

```
KYBERLIFT_WORKER_KINDS=scan,preview kyberlift serve          # no Docker access needed
KYBERLIFT_SANDBOX_IMAGE=golang:1.27 kyberlift worker --kinds verify   # where Docker is
```

Both use the same database; the worker takes only verify jobs from the queue. Do not mount the
Docker socket into the API container from `docker-compose.yml`.

## What this does not do

- It does not make a gVisor or kernel escape impossible. It adds a boundary; it is not a proof.
- The download step can reach whatever its Docker network can reach. It runs no project code, but
  restricting its egress to the proxy is up to you (`KYBERLIFT_SANDBOX_FETCH_NETWORK`).
- Private modules are not supported: credentials are never given to either step.
- cgo is off (`CGO_ENABLED=0`); projects that need a C toolchain will not build.
- Tests that write into their own source directory fail, because the source is read-only. That
  shows up as a failing baseline, so the run is `BLOCKED` rather than wrongly passed or failed.
- The project needs a `go.mod` at its root and a complete `go.sum`; the image's Go version must
  satisfy the `go` line (no toolchain is downloaded).
- Limits are per command, not per user: there are no quotas across runs.
