# Progress

## Current phase
Phase 3 complete. Next: Phase 4 (migration planner and the two Go recipes).

## Completed
- Phase 0: environment inspected, repository scaffold, git, virtualenv, Makefile, CI workflow,
  docker-compose (PostgreSQL only), .env.example.
- Phase 1: Go AST analyzer, shared finding schema, baseline classification policy, `kyberlift scan`
  (text + JSON, exit codes), 19 labelled fixtures, Go and Python tests.
- Phase 2: crypto asset inventory, CycloneDX 1.7 JSON export, offline validation against the
  official schema, `kyberlift cbom` (scan a directory or convert a findings file).
- Phase 3: context-aware risk engine (`docs/security/risk-model.md`), six-point explanations,
  crypto usage graph (JSON), migration report; `kyberlift report` and `kyberlift graph`.
- Confirmed by the project owner on macOS (Python 3.15 venv): lint clean, Go tests pass,
  Phase 1 (68 tests) and Phase 2 (97 tests, CBOM demo) both pass; the owner's Go is 1.27.3.

## Remaining
Phases 4–12 (planner and recipes, patch engine, verifier, API + DB,
dashboard, GitHub App, AI explanations, hardening + 30-example benchmark, docs/deployment).

## Tests executed (2026-11-11, Ubuntu 24.04, Go 1.24.7, Python 3.13.18)
- `go vet ./... && go test ./...` in go/analyzer: pass (9 test functions, 25 table cases).
- `pytest`: 123 passed, 1 skipped after Phase 3 (96 after Phase 2, 67 after Phase 1) (unreadable-file test is skipped when running as root; the same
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
- Risk context is per repository, not per service or path. No recipe is implemented, so every
  assessment reports automation as not available (recipes are named as planned).
- The usage graph has no service/peer nodes; nothing static supports them.
- CBOM validated only with `jsonschema` against the official schema; not yet cross-checked with
  the separate `cyclonedx-cli` tool.
- CIRCL SLH-DSA rule omitted (package path unverified). CIRCL rules are covered only by a Go
  unit test, not by a compilable fixture (module proxy unreachable here).
- See README "Known gaps" for detection coverage limits.

## Important decisions
See docs/architecture-decisions.md (ADR-001 … ADR-010).

## Next steps
1. Phase 4: migration states, recipe format, `go-tls-pq-readiness` and `go-toolchain-pq-readiness`,
   `kyberlift plan`.
2. Phase 5: patch engine working on an isolated copy, `kyberlift patch --dry-run`, idempotency.
3. Phase 6: verifier. The owner's machine has Go 1.27.3; the build sandbox has 1.24.7, where the
   negotiated TLS group is not public API (ADR-004), so handshake tests must handle both.
