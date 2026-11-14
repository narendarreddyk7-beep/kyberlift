# Progress

## Current phase
Phase 12 complete: all planned phases are implemented (release 0.1.0, pre-release). Still waiting on the owner: a live GitHub App test, a live AI model test, a real `docker compose build` (or a push so CI runs it).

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
- Phase 8: web dashboard (10 pages, typed API client, light and dark themes, responsive),
  read endpoints for it (dashboard, findings, finding detail with code excerpt, report, graph,
  plan, lists, settings), API serves the built UI; `make web`, `make web-test`, `make web-dev`.
- Phase 9: GitHub App auth (JWT, scoped installation tokens), pull-request creation for PASSED
  verifications (hash-checked against the default branch, new branch only, never merges),
  PR description, signature-checked webhooks, pull_requests table (migration 0002),
  `kyberlift github status|pr`, dashboard panel with confirmation, setup guide.
- Phase 10: optional AI explanations (off by default; OpenAI-compatible and Anthropic providers),
  code-sharing controls, prompt-injection handling, contradiction checks; `kyberlift explain`,
  `/api/v1/ai/*`, finding-page panel. Also stopped the pull-request panel calling GitHub when it
  has nothing to offer (removed the React act() warnings the owner saw).
- Phase 11: accounts (scrypt passwords, hashed server-side sessions, HttpOnly SameSite=Strict
  cookie), viewer/operator/admin roles with per-repository grants enforced on every route
  (404 for repositories without a grant), admin account endpoints and `kyberlift users
  add|list|grant|disable|enable|passwd`, Host allow-list (DNS rebinding), required request header
  on writes (cross-site requests), login throttling, security headers, body size limits with a
  required Content-Length, `serve` refuses network addresses in local mode; dashboard sign-in,
  sign-out and role-aware controls; `make audit` (secret scan, pip-audit, npm audit, govulncheck)
  in CI; 36-repository scanner benchmark with precision/recall (`make benchmark`,
  docs/benchmark.md); security review (docs/security/security-review.md); OpenAPI document
  regenerated and kept current by a test.
- Confirmed by the project owner on macOS (Python 3.15 venv): lint clean, Go tests pass,
  Phases 1–10 pass (latest: 225 Python and 23 web tests; dashboard loads in the owner's browser); the owner's Go is 1.27.3.

- Phase 12: container image (Dockerfile, .dockerignore) and hardened Compose file (non-root,
  read-only root, no capabilities, read-only repositories, loopback port, optional PostgreSQL
  profile); `make demo` end-to-end script with a test; deployment guide; architecture overview;
  user guide split out of the README; README rewritten; CHANGELOG; ADR-022; `make help`;
  PostgreSQL test (opt-in locally, always in CI); CI builds and exercises the real image.
- Detection round: key methods, `crypto.Signer` variables, dot imports, `crypto/dsa`, JWT
  signing methods and `net/http` TLS, by reading types off the source (ADR-023). Closed all 9
  misses of the old benchmark, which is therefore now a regression set; a new held-out set
  measures what remains.
- Job queue: scans, previews and verifications run in a background worker with progress
  (ADR-024, migration 0004, `/api/v1/jobs`); the dashboard follows the job. Checked on a live
  server with the real worker thread: all three job kinds ran and verification PASSED.
- First CI runs on GitHub (2026-11-12, owner's private repository): the container job passed
  (first x86-64 image build, scan/preview/verify PASSED inside it) and every test step passed,
  including PostgreSQL 16. `make audit` failed on pip 25.0.1 in CI's virtual environment, then the
  govulncheck install failed because it needs Go 1.26+. Fixed: pip upgraded in setup and image,
  tests and audit on stable Go, a minimum-Go (1.24) job, image on Go 1.27.
- Live GitHub test by the project owner (2026-11-12): verification PASSED on a private test
  repository and Kyberlift opened pull request #1 there through a GitHub App (new branch, one
  commit, nothing merged). The setup exposed three gaps, now fixed: `github status` did not check
  the key file, a missing permission or repository selection was reported as "not installed",
  and the guide did not match GitHub's current app pages (Credentials, Key pairs).
  `scripts/github_diagnose.py` added.
- Confirmed by the project owner on macOS (Apple silicon, Colima): Phase 12 lint and tests
  (264 Python, 29 web), `make demo` PASSED on Go 1.27.3, and the first real `docker compose build`
  (83 s); the container started healthy with accounts authentication, and a scan, preview and
  verification (PASSED) ran inside it through the API.
- Confirmed by the project owner on macOS: Phase 11 accounts flow (CLI accounts, admin
  registration through the API, viewer sees only the granted repository, controls hidden).

## Remaining
Beyond the MVP, in priority order: more recipes (TLS certificates and signatures need ML-DSA
support in the ecosystem first); Python and Java recipes; languages other than Go, Python and Java. Open security items: docs/security/security-review.md.

## Tests executed (2026-11-12, Ubuntu 24.04, Go 1.24.7, Python 3.13.18, PostgreSQL 16)
- `go vet ./... && go test ./...` in go/analyzer: pass (9 test functions, 25 table cases).
- Web: `tsc` clean, 29 Vitest tests pass, production build succeeds; sign-in, viewer view and
  sign-out exercised in headless Chromium against a live API with no console errors.
- Live API (uvicorn) with curl: local mode, accounts created by the CLI, 401 after the first
  account, 400 for a foreign Host, 403 for a viewer scan and for a write without the header,
  scan succeeds after an operator grant; the server log contains no password.
- `make audit`: secret scan 0 findings, pip-audit no known vulnerabilities, npm audit 0;
  govulncheck not run here (Go module proxy unreachable), CI runs it.
- PostgreSQL 16 (local server): migrations up and down and the full API flow with accounts pass.
- Container: no registry reachable here, so the image was not built. Build stages simulated
  from a clean context and run as uid 10001 with a read-only tree: refuses to start without an
  admin, healthcheck passes, scan/preview/verify PASSED. Compose security options checked with a
  real scratch-based probe container (found and fixed the tmpfs noexec problem).
- `make demo`: completes with verification PASSED.
- `make benchmark`: held-out precision 1.00 recall 0.36 (a new probe set; the previous one scored 0.40 when new and is now in the regression set), regression 1.00/1.00, fixtures 1.00/1.00; no false alarms in any of the 84 Go repositories. Python (detection only, added after): development set 1.00/1.00, held-out precision 0.90 recall 0.56 on 16 cases scored once, with one less-specific finding counted as a false alarm. Java (detection only, token-level): development set 1.00/1.00, held-out precision 0.82 recall 0.50 on 16 cases scored once; both false alarms are "cannot tell" answers on lines a reviewer can read. The 23 Java benchmark files that need only the JDK compile with javac 21; the 9 that use third-party libraries (Bouncy Castle, JWT libraries, Apache HttpClient, or a class deliberately left undefined) were not compiled. The analyzer has not been run on a real Java project.
- `pytest`: 263 passed, 3 skipped after Phase 12 (the 2 PostgreSQL tests pass when a server is given; 247 after Phase 11; 224 after Phase 10; 212 after Phase 9; 193 after Phase 8; 190 after Phase 7; 179 after Phase 6; 171 after Phase 5; 146 after Phase 4; 123 after Phase 3; 96 after Phase 2, 67 after Phase 1) (unreadable-file test is skipped when running as root; the same
  behaviour was checked by hand with the analyzer run as uid 65534: file reported as
  "unreadable: permission denied").
- `ruff check`, `ruff format --check`, `mypy --strict`: clean.
- All fixtures except `invalid-source` build with `go build ./...`.

## Known bugs / limitations
- Container: confirmed on macOS arm64 only; not yet built for x86-64 (CI will) or run behind a
  reverse proxy. The GitHub Actions workflow has not run yet.
- Fixture snippets include the `// want:` label comments (cosmetic).
- Phase 5 tests run the generated Go tests for real: they fail on unpatched fixtures (hybrid
  handshake rejected) and pass on patched ones; 50 repeated runs with -race passed.
- Verification of other repositories needs the sandbox (docs/security/sandbox.md). Its 36 tests
  pass with real containers (Docker 29.9, a local Go 1.24.7 image), including hostile test code
  that tries the network, root, host secrets, writes, a timeout, an output flood, memory and
  process exhaustion, and a full API verify of a non-fixture repository. They ran under `runc`
  via a test-only switch: gVisor could not be downloaded in the development workspace, so the
  real runtime policy is covered only by unit tests there and by the CI job `sandbox-gvisor`.
  First gVisor run in CI (2026-11-13): 35 of 36 passed; the process limit was not enforced and
  was changed to RLIMIT_NPROC; the next run passed 36 of 36 under gVisor. The job is now required.
  The download step was tested against a module proxy on disk, not proxy.golang.org. Not tried on
  macOS.
- PostgreSQL: tested against a local PostgreSQL 16 server and in CI (opt-in test), not through
  the Compose postgres profile.
- AI: never run against a real model. Tests use recorded request/response shapes from the
  providers' documentation; real behaviour depends on the model the operator chooses.
- GitHub: one live run (below); rate limits, organisation installations, GitHub Enterprise and
  webhooks are still untested against real GitHub.
- Dashboard: no per-finding selection in the planner (a recipe is previewed for all its ready
  findings); long operations show a busy label, not progress; not tested in Safari or Firefox.
- Job queue: one worker thread, jobs run one at a time; no cancellation, no per-user quota, and
  a job running during a restart is failed rather than resumed. Login throttling is per process
  and in memory (see the security review for all open items). Accounts are local to Kyberlift
  (no SSO).
- No `apply` command: a verified patch reaches the repository only as a pull request (or by the
  reviewer running `git apply`); Kyberlift never writes to a repository itself.
- Test generation skips methods, functions with parameters it cannot fill, and server configs
  held in package variables (their certificates cannot be trusted by a test peer).
- Risk context is per repository, not per service or path.
- Recipe preconditions use scan facts only: go.work files, runtime GODEBUG and dependency
  compatibility are not checked at plan time (the last is a verification step).
- The usage graph has no service/peer nodes; nothing static supports them.
- CBOM validated only with `jsonschema` against the official schema; not yet cross-checked with
  the separate `cyclonedx-cli` tool.
- CIRCL SLH-DSA rule omitted (package path unverified). CIRCL rules are covered only by a Go
  unit test, not by a compilable fixture (module proxy unreachable here).
- Detection coverage limits: docs/user-guide.md ("Known gaps") and docs/benchmark.md.

## Important decisions
See docs/architecture-decisions.md (ADR-001 … ADR-022).

## Next steps
1. Owner (optional): live AI test with a local model (docs/security/ai-assistant.md).
2. Owner (optional): push to a GitHub repository you own so CI runs, including the x86-64
   container build.
3. Then the post-MVP work listed under Remaining, starting with the verification sandbox.
