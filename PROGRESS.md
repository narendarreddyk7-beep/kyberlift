# Progress

## Current phase
Phase 1 complete. Next: Phase 2 (CycloneDX 1.7 CBOM).

## Completed
- Phase 0: environment inspected, repository scaffold, git, virtualenv, Makefile, CI workflow,
  docker-compose (PostgreSQL only), .env.example.
- Phase 1: Go AST analyzer, shared finding schema, baseline classification policy, `kyberlift scan`
  (text + JSON, exit codes), 19 labelled fixtures, Go and Python tests.

## Remaining
Phases 2–12 (CBOM, risk engine + usage graph, planner, patch engine, verifier, API + DB,
dashboard, GitHub App, AI explanations, hardening + 30-example benchmark, docs/deployment).

## Tests executed (2026-11-11, Ubuntu 24.04, Go 1.24.7, Python 3.13.18)
- `go vet ./... && go test ./...` in go/analyzer: pass (9 test functions, 25 table cases).
- `pytest`: 67 passed, 1 skipped (unreadable-file test is skipped when running as root; the same
  behaviour was checked by hand with the analyzer run as uid 65534: file reported as
  "unreadable: permission denied").
- `ruff check`, `ruff format --check`, `mypy --strict`: clean.
- All fixtures except `invalid-source` build with `go build ./...`.

## Known bugs / limitations
- Not run: Docker. The daemon is not running in the build environment, so `make dev` /
  docker-compose.yml is untested. The GitHub Actions workflow has not been run either.
- Fixture snippets include the `// want:` label comments (cosmetic).
- `classical-tls/client.go` yields two findings for one config (literal with defaults, then an
  assignment that overrides it); the scanner does not link them.
- CIRCL SLH-DSA rule omitted (package path unverified). CIRCL rules are covered only by a Go
  unit test, not by a compilable fixture (module proxy unreachable here).
- See README "Known gaps" for detection coverage limits.

## Important decisions
See docs/architecture-decisions.md (ADR-001 … ADR-009).

## Next steps
1. Phase 2: read the CycloneDX 1.7 JSON schema, map findings to `cryptographic-asset`
   components, add `kyberlift cbom`, validate against the official schema in tests.
2. Phase 3: context-aware risk engine, usage graph, migration report.
3. Before Phase 6: decide the verifier toolchain (see ADR-004 open item).
