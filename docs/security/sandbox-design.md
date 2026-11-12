# Sandbox design for verifying external repositories

**Status: design only. Not implemented.** Today the verifier executes code only for trees that
are byte-identical to Kyberlift's own fixtures (`packages/kyberlift/verifier/trust.py`), and there
is no flag to override that. This document records what must exist before that gate is widened.

## Why a plain container is not enough
`go build` and `go test` run arbitrary code from the repository (tests, `init` functions,
`go:generate` is not run but cgo and test binaries are). A default Docker container shares the
host kernel; a kernel bug or a mounted Docker socket is a full host compromise.

## Required properties
| Property | Mechanism |
|---|---|
| Kernel isolation | gVisor (`runsc`) as the minimum; Firecracker microVMs for multi-tenant hosting |
| No host secrets | fresh rootfs; nothing mounted except the workspace copy; empty environment |
| No production access / network | no network namespace interfaces except loopback (generated tests need 127.0.0.1) |
| Dependencies | fetched beforehand by a separate, network-enabled but code-free step (`go mod download` against an allow-listed proxy), then mounted read-only |
| Non-root | unprivileged UID, no capabilities, `no-new-privileges`, read-only root, seccomp default profile |
| Filesystem | workspace is the only writable mount, size-limited tmpfs for caches |
| Resources | CPU, memory, pids and wall-clock limits per step; the whole run is killed on timeout |
| Artifacts | only the JSON test stream and logs leave the sandbox, size-capped and treated as untrusted text |
| Control plane | the API never passes the host Docker socket to request handlers; a dedicated worker with a narrow job queue starts sandboxes |

## What stays the same
The pipeline, statuses and evidence format in `verifier/engine.py` do not change; only the
function that runs a command is replaced by one that runs it inside the sandbox.

## Open questions
Private module dependencies (credentials must never enter the sandbox), cgo toolchains, and
per-tenant cache isolation.
