# Progress

## Current phase
Phase 7 complete. Next: Phase 8 (web dashboard).

## Completed
- Phase 0: environment inspected, repository scaffold, git, virtualenv, Makefile, CI workflow,
  docker-compose (PostgreSQL only), .env.example.
- Phase 1: Go AST analyzer, shared finding schema, baseline classification policy, `kyberlift scan`
  (text + JSON, exit codes), 19 labelled fixtures, Go and Python tests.
- Phase 2: crypto asset inventory, CycloneDX 1.7 JSON export, offline validation against the
  official schema, `kyberlift cbom` (scan a directory or convert a findings file).
- Phase 3: context-aware risk engine (`docs/security/risk-model.md`), six-point explanations,
  crypto usage graph (JSON), migration report; `kyberlift report` and `kyberlift graph`.
- Phase 4: migration state machine, recipe format, two Go recipes with precondition checks,
  plan generator; `kyberlift plan` and `kyberlift recipes`.
- Phase 5: patch engine (isolated workspace, re-checked preconditions, two transformations,
  unified + rollback diff, 9 static checks, idempotency), approval by plan id, patch files,
  generated Go regression tests; `kyberlift patch --dry-run | --output-dir --approve-plan`.
  Scanner 0.2.0: links CurvePreferences/MaxVersion assignments to their tls.Config literal,
  so `classical-tls/client.go` is now one finding and READY_FOR_REVIEW (was NEEDS_CONTEXT).
- Phase 6: verifier (inputs and trust gate, baseline, apply, format, build, vet, existing tests,
  generated migration/interoperability tests, before/after snapshot comparison), statuses
  PASSED/FAILED/PARTIAL/BLOCKED, evidence report; `kyberlift verify`, `make verify-demo`;
  sandbox design document (design only).
- Phase 7: FastAPI app (versioned routes, validation, uniform errors, request log, OpenAPI),
  eight tables with Alembic migration 0001, workspace allow-list for paths, optional bearer
  token, audit events; `kyberlift serve`, `kyberlift db upgrade`, `make api`.
- Confirmed by the project owner on macOS (Python 3.15 venv): lint clean, Go tests pass,
  Phases 1–6 pass (68, 97, 124, 147, 172 and 180 tests; verifier PASSED on Go 1.27.3); the owner's Go is 1.27.3.

## Remaining
Phases 8–12 (, verifier, API + DB,
dashboard, GitHub App, AI explanations, hardening + 30-example benchmark, docs/deployment).

## Tests executed (2026-11-11, Ubuntu 24.04, Go 1.24.7, Python 3.13.18)
- `go vet ./... && go test ./...` in go/analyzer: pass (9 test functions, 25 table cases).
- `pytest`: 190 passed, 1 skipped after Phase 7 (179 after Phase 6; 171 after Phase 5; 146 after Phase 4; 123 after Phase 3; 96 after Phase 2, 67 after Phase 1) (unreadable-file test is skipped when running as root; the same
  behaviour was checked by hand with the analyzer run as uid 65534: file reported as
  "unreadable: permission denied").
- `ruff check`, `ruff format --check`, `mypy --strict`: clean.
- All fixtures except `invalid-source` build with `go build ./...`.

## Known bugs / limitations
- Not run: Docker. The daemon is not running in the build environment, so `make dev` /
  docker-compose.yml is untested. The GitHub Actions workflow has not been run either.
- Fixture snippets include the `// want:` label comments (cosmetic).
- Phase 5 tests run the generated Go tests for real: they fail on unpatched fixtures (hybrid
  handshake rejected) and pass on patched ones; 50 repeated runs with -race passed.
- Verification executes code only for bundled fixtures. The sandbox for other repositories is
  designed (docs/security/sandbox-design.md) but not built, so verifying your own code is BLOCKED.
- API: tested with SQLite only. PostgreSQL through docker compose is configured but not run
  (no Docker daemon in the build environment). No API container image yet.
- API: single shared token, no users or roles; scans and verification block the request.
- No `apply` command: a verified patch is applied by the reviewer (`git apply`) until the GitHub
  pull-request flow (Phase 9) exists.
- Test generation skips methods, functions with parameters it cannot fill, and server configs
  held in package variables (their certificates cannot be trusted by a test peer).
- Risk context is per repository, not per service or path. Recipes can plan changes, but patch
  generation is not implemented, so every assessment still reports automation as not available.
- Recipe preconditions use scan facts only: go.work files, runtime GODEBUG and dependency
  compatibility are not checked at plan time (the last is a verification step).
- The usage graph has no service/peer nodes; nothing static supports them.
- CBOM validated only with `jsonschema` against the official schema; not yet cross-checked with
  the separate `cyclonedx-cli` tool.
- CIRCL SLH-DSA rule omitted (package path unverified). CIRCL rules are covered only by a Go
  unit test, not by a compilable fixture (module proxy unreachable here).
- See README "Known gaps" for detection coverage limits.

## Important decisions
See docs/architecture-decisions.md (ADR-001 … ADR-017).

## Next steps
1. Phase 8: React + TypeScript + Vite + Tailwind dashboard on the API (10 pages), typed client,
   Vitest. Needs a few read endpoints (dashboard summary, report, graph, findings across scans).
2. Phase 9 needs the owner's GitHub App credentials and a test repository: will pause for those.
