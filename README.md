# Kyberlift

Kyberlift finds the cryptography in a Go codebase and helps plan reviewable migrations toward
post-quantum cryptography. It scans source code, explains the risk of each finding, proposes a
migration where a safe recipe exists, generates the patch and regression tests, verifies the
result, and can open a pull request for a person to review. It never merges anything.

```
scan ─▶ findings ─▶ risk report ─▶ migration plan ─▶ approved patch ─▶ verification ─▶ evidence ─▶ pull request
                    CBOM, graph                       + generated tests                            (human review)
```

**Status: early pre-release (0.1.0).** It is not certified, validated or independently audited,
and a clean scan does not mean a codebase is free of quantum-vulnerable cryptography. Detection
quality is measured in `docs/benchmark.md` (precision 0.97, recall 0.80 on 36 labelled
repositories, with every miss listed). Only Go is supported. Patches exist for one kind of change
(adding the hybrid X25519MLKEM768 group to TLS configurations, and the Go version that needs).
Running the verification on your own repositories needs a sandbox that is not built yet; today it
runs only on Kyberlift's bundled examples. Open security items are in
`docs/security/security-review.md`.

## Quick start

Requires Python 3.12+, Go 1.24+ and, for the dashboard, Node.js 22+.

```bash
make setup      # creates .venv and installs Kyberlift
make demo       # scan -> CBOM -> report -> plan -> approved patch -> verification, into ./demo-output
```

`make demo` works on a scratch copy of a bundled example and needs no network, credentials or AI.
It ends with `verification status: PASSED` and leaves every artifact in `./demo-output`.

To scan your own code:

```bash
.venv/bin/kyberlift scan /path/to/your/go/project
.venv/bin/kyberlift report /path/to/your/go/project --data-sensitivity confidential --exposure internet
.venv/bin/kyberlift plan /path/to/your/go/project
```

### Dashboard

```bash
make web        # build the dashboard once
make api        # API and dashboard at http://127.0.0.1:8000
```

Repositories must sit inside an approved workspace (`KYBERLIFT_WORKSPACES`; `make api` approves
`examples/go`). With no accounts the dashboard is a single-user tool on 127.0.0.1. To share it,
create accounts (`kyberlift users add alice --role admin`) and read `docs/deployment.md`.

### Docker

```bash
docker compose build
docker compose run --rm api kyberlift users add alice --role admin
docker compose up -d                       # http://127.0.0.1:8000
```

The container mounts the folder named by `KYBERLIFT_HOST_WORKSPACE` (default `./examples/go`)
read-only. Details and a production checklist are in `docs/deployment.md`.

## Documentation

| Document | Contents |
|---|---|
| `docs/user-guide.md` | every command, the HTTP API, accounts and roles, dashboard, GitHub and AI integrations |
| `docs/deployment.md` | running locally, in Docker and on a server; configuration; backups; upgrades |
| `docs/architecture/overview.md` | components and how data moves between them |
| `docs/architecture-decisions.md` | why things are built the way they are (ADR-001 to ADR-022) |
| `docs/security/` | risk model, security review, sandbox design, GitHub App and AI assistant |
| `docs/benchmark.md` | scanner precision and recall, with every miss |
| `recipes/README.md` | migration recipes and their preconditions |
| `PROGRESS.md` | what is done, what is not, and how it was tested |
| `CHANGELOG.md` | release notes |

## Development

```bash
make lint           # ruff, mypy, go vet, label check
make test           # Go and Python tests
make web-test       # dashboard type check and tests
make benchmark      # scanner precision/recall; fails if docs/benchmark.md is stale
make audit          # secret scan and dependency vulnerability checks
make help           # every target
```

```
go/analyzer/                Go AST analyzer (standard library only)
packages/kyberlift/         Python package: scanner, cbom, risk engine, graph, recipes, planner,
                            patch engine, verifier, GitHub, AI assistant, API, CLI
apps/web/                   React + TypeScript dashboard
infrastructure/migrations/  database migrations (Alembic)
examples/go/                labelled example repositories used by the tests and the demo
tests/                      unit, integration and benchmark tests
scripts/                    demo, benchmark, secret scan, label and OpenAPI generators
docs/                       documentation (see above)
```

## Ground rules

Kyberlift does not invent cryptography; it points to the NIST standards (FIPS 203 ML-KEM,
FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and to what Go's standard library ships. Algorithms are chosen
by recipes written and reviewed by people, never by the AI assistant. Every patch needs an explicit
approval of the exact plan it implements, every pull request needs a person to open and merge it,
and no repository is changed in place.
