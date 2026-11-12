# Kyberlift

Discovers cryptographic usage in source code and helps plan reviewable migrations to
post-quantum cryptography.

**Status: early pre-release.** The Go scanner, CLI, CycloneDX CBOM export, risk report, usage graph,
migration planning and patch generation, verification of Kyberlift's own fixtures, an HTTP API with a
database, accounts with per-repository roles, a web dashboard, GitHub pull requests for verified changes
and optional AI explanations work. Verifying repositories other than the bundled fixtures needs a
sandbox that is not built yet (see `PROGRESS.md`). Kyberlift is not certified, validated or
independently audited, and a clean scan does not show that a codebase is free of quantum-vulnerable
cryptography. Measured detection quality is in `docs/benchmark.md`.

## What works today

`kyberlift scan <dir>` statically analyses Go source (nothing is built or executed) and reports:

| Area | Detected |
|---|---|
| RSA | key generation, OAEP / PKCS#1 v1.5 encryption, PKCS#1 v1.5 / PSS signatures (`crypto/rsa`) |
| ECDSA, Ed25519 | key generation, sign, verify |
| ECDH | `crypto/ecdh` curve selection, `.ECDH()` calls (heuristic), `x/crypto/curve25519` |
| Elliptic curves | `crypto/elliptic` curve selection (purpose reported as UNKNOWN) |
| X.509 | certificate / CSR creation, explicit classical signature-algorithm constants |
| TLS | `tls.Config` literals and `CurvePreferences` assignments: explicit classical groups, explicit hybrid groups, defaults (rated using the go.mod `go` line, `godebug` and `//go:debug`), `MaxVersion` below TLS 1.3 |
| Post-quantum | `crypto/mlkem`; CIRCL ML-KEM and ML-DSA packages |

Each finding has a stable id, file and line, the source snippet, purpose, quantum relevance,
baseline risk with its rationale, confidence, explicit assumptions and a next step.
An import with no detected operation is reported as `IMPORT_ONLY`, not as usage.

### Known gaps
Intra-file tracking only: a `CurvePreferences` or `MaxVersion` assignment is linked to its `tls.Config`
literal when the variable is bound once in the same file; aliases and other files are not followed.
No type information (method calls on keys such as `key.Sign(...)` or `crypto.Signer` are not
resolved; dot-imports are not resolved); `tls.Config` values built without a composite literal;
cipher suites; SSH, JWT and other libraries; dependencies and vendored code; non-Go languages;
runtime configuration. Skipped: `vendor`, `node_modules`, `testdata`, `third_party`, directories
starting with `.` or `_`, symlinks, and files over 1 MiB (configurable).
`docs/benchmark.md` lists every case the scanner misses in its labelled benchmark.

## Install

Requires Python 3.12+ and Go 1.24+.

```bash
make setup          # creates .venv and installs kyberlift
make test           # Go and Python tests
make lint
```

## Use

```bash
.venv/bin/kyberlift scan ./examples/go/classical-tls
.venv/bin/kyberlift scan ./examples/go/classical-tls --format json --output findings.json
```

### CBOM

```bash
.venv/bin/kyberlift cbom ./examples/go/classical-tls --output kyberlift.cdx.json
.venv/bin/kyberlift cbom --from-findings findings.json        # convert an earlier scan
```

Writes a CycloneDX 1.7 JSON document and validates it against the official schema (bundled in
`packages/kyberlift/cbom/schemas/`) before writing; an invalid document is never written.
Algorithms, TLS configurations and certificate creation become `cryptographic-asset` components
with source locations in `evidence.occurrences`. Each TLS configuration depends on the key
exchange groups it lists. Attributes that static analysis cannot determine (key size, curve,
negotiated version, certificate fields) are omitted and named in `kyberlift:unresolved`
properties. Import-only findings are not exported as assets.

### Risk report and usage graph

```bash
.venv/bin/kyberlift report ./examples/go/classical-tls
.venv/bin/kyberlift report ./examples/go/classical-tls --data-sensitivity long_lived_secret --exposure internet
.venv/bin/kyberlift report ./examples/go --context examples/context.example.json --format json -o report.json
.venv/bin/kyberlift graph  ./examples/go/classical-ecdh -o graph.json
```

`report` applies the deterministic risk model in `docs/security/risk-model.md`. Without context
the levels are baselines and the report says which facts are missing. No finding becomes CRITICAL
unless you state that the data is a long-lived secret on an internet-exposed path; signatures are
never CRITICAL; undetermined usage stays UNKNOWN. `graph` exports repository, file, operation,
algorithm and library nodes with CONFIRMED or INFERRED edges. Peers are not modelled.

### Migration plan

```bash
.venv/bin/kyberlift recipes
.venv/bin/kyberlift plan ./examples/go/classical-tls
.venv/bin/kyberlift plan ./examples/go/legacy-toolchain-tls --format json -o plan.json
```

`plan` is read-only. For each finding a recipe applies to, it evaluates the recipe's documented
preconditions against scan facts and reports `READY_FOR_REVIEW` (all satisfied), `NEEDS_CONTEXT`
(something could not be determined) or `BLOCKED` (a precondition fails), with affected files,
required tests, dependencies on other systems, limitations and rollback. Findings without a
recipe (RSA, ECDSA, ECDH, certificates, capped TLS versions) are listed for expert review.
Two recipes exist: `go-tls-pq-readiness` and `go-toolchain-pq-readiness` (see `recipes/README.md`).
Generating and applying patches are separate, explicitly approved steps that are not built yet.

### Patch preview and patch files

```bash
.venv/bin/kyberlift patch ./examples/go/classical-tls --recipe go-tls-pq-readiness --dry-run
.venv/bin/kyberlift plan  ./examples/go/classical-tls                      # note the plan id
.venv/bin/kyberlift patch ./examples/go/classical-tls --recipe go-tls-pq-readiness \
    --output-dir ../kyberlift-patch --approve-plan <plan id>
```

The repository is never modified. The engine rescans, rebuilds the plan, copies the source into a
private temporary directory (leaving out `.git`, symlinks and credential-like files), applies the
recipe's single transformation there and returns a unified diff plus a rollback diff. Before a
diff is returned it must pass static checks: preconditions re-evaluated on the copy, only planned
files changed, only the targeted lines changed (gofmt may re-align neighbours, whitespace only),
changed files parse and keep gofmt format, a fresh scan shows the intended result and no other
finding moved, a second run changes nothing, and `git apply` reproduces the patched files and the
rollback restores the originals byte for byte. If any check fails, no diff is returned.

`--dry-run` needs no approval and writes nothing. Writing files needs `--approve-plan` with the
id of the plan for the source as it is now; an approval for an older state is rejected. Patch
files go to a new or empty directory outside the repository: `patch.diff`, `rollback.diff`,
`patch.json`, and, when they could be generated, `tests.diff` and `generated_tests/`.

Generated regression tests (`kyberlift_pq_readiness_test.go`) are kept out of the source diff.
They check that the hybrid group is listed, that a TLS 1.3 handshake with a peer limited to
X25519MLKEM768 succeeds, that classical-only peers still connect, that an unlisted group is still
rejected, and log a settings snapshot. Handshakes use loopback TCP and a throwaway certificate.
They are only generated when the configuration comes from a plain function with parameters the
generator can fill, or a package variable; otherwise the reason is listed. **Nothing in this
step compiles or runs code**; running the tests is the verifier's job (Phase 6).

### Verification and evidence

```bash
make verify-demo        # scratch copy of a fixture: plan -> patch -> verify -> evidence.json
.venv/bin/kyberlift verify <repo> --patch-dir <patch dir> --output evidence.json
```

`verify` checks the patch files against their recorded hashes and the source against the
revision the patch was made for, then works in two private copies. On the original it confirms
the build and existing tests pass, and runs the generated tests to see them fail. On the patched
copy it runs gofmt checks, `go build`, `go vet`, existing tests and the generated handshake
tests, and compares the logged TLS settings before and after.

| Status | Meaning |
|---|---|
| PASSED | every required step ran and passed |
| PARTIAL | everything that ran passed, but a required step could not run (for example no test could be generated) |
| FAILED | a step failed; the patch is not verified |
| BLOCKED | nothing was executed: inputs do not match, the original is already broken, or the code is not trusted |

**Only Kyberlift's own fixtures are executed.** A tree must be byte-identical to a directory under
`examples/go`; there is no override. Running your own repositories needs the sandbox described in
`docs/security/sandbox-design.md`, which is not built. The evidence report (JSON) records source
and patch hashes, recipe version, Go toolchain, every step and test outcome, and limitations.
Exit codes: `0` PASSED, `1` PARTIAL, `2` usage, `3` FAILED, `4` BLOCKED.

### HTTP API

```bash
make api          # applies migrations, then serves http://127.0.0.1:8000 (docs at /api/docs)
```

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/health` | status, version, database, auth mode |
| POST, GET | `/api/v1/repositories`, `/{id}` | register a directory inside an approved workspace; list; read |
| POST, GET | `/api/v1/scans`, `/{id}`, `/{id}/findings`, `/{id}/cbom` | run a scan by repository id; results; validated CBOM |
| POST | `/api/v1/migrations/preview` | plan and dry-run a recipe (stores plan and preview) |
| GET | `/api/v1/migrations/{id}` | plan, proposed diff, state |
| POST | `/api/v1/migrations/{id}/verify` | approve the previewed plan id, prepare and verify the patch |
| GET | `/api/v1/verifications/{id}`, `/api/v1/evidence/{id}` | verification result, evidence files |
| GET | `/api/v1/recipes` | available recipes |

Safety properties, all enforced on the server and covered by tests:

- Clients send a filesystem path only when registering a repository. It must be absolute, exist,
  and resolve (after following symlinks) inside `KYBERLIFT_WORKSPACES`; it is re-checked on every
  scan. With no workspace configured, nothing can be registered.
- Verification requires the plan id from the preview in the request body. A wrong id, or a source
  that changed since the preview, is refused.
- Every route except health, sign-in and the signed GitHub webhook needs an identity: a session
  from an account (below), or `KYBERLIFT_API_TOKEN` as a bearer token for automation (acts as admin).
  With neither configured the API runs in local single-user mode, and `kyberlift serve` refuses to
  listen on a non-loopback address.
- Requests whose `Host` is not in `KYBERLIFT_ALLOWED_HOSTS` (default: loopback names) are refused,
  which stops DNS-rebinding attacks. State-changing requests from a browser must carry the
  `X-Kyberlift-Request` header, which other sites cannot add. Bodies over 2 MB are refused.
- Scans and verification run inside the request (no background jobs yet), so large repositories
  will make requests slow.

### Accounts and roles

Without accounts, the API is a single-user tool on 127.0.0.1. To share it, create an admin; this
ends local mode, and from then on everyone signs in on the dashboard.

```bash
.venv/bin/kyberlift users add alice --role admin        # prompts for a password (12+ characters)
.venv/bin/kyberlift users add bob --role operator
.venv/bin/kyberlift users grant bob --repository demo --role operator
.venv/bin/kyberlift users list
.venv/bin/kyberlift users disable bob                   # also ends bob's sessions
```

| Role | Can |
|---|---|
| viewer | read scans, findings, reports, plans, verifications and evidence of granted repositories |
| operator | also scan, preview, approve and verify, ask for AI explanations and open pull requests on repositories where the grant is operator |
| admin | everything on every repository, register repositories, manage accounts (CLI or `/api/v1/users`) |

A user's effective role on a repository is the lower of their own role and the grant. Repositories
without a grant are invisible (404, the same answer as for an id that does not exist). Sessions are
HttpOnly, SameSite=Strict cookies valid for 12 hours; only a hash of the session token is stored.
Before exposing the API on a network, read `docs/security/security-review.md` (HTTPS,
`KYBERLIFT_COOKIE_SECURE`, `KYBERLIFT_ALLOWED_HOSTS`, rate limits at a proxy).

### Web dashboard

Requires Node.js 22 or newer.

```bash
make web      # install packages and build apps/web/dist (once, and after UI changes)
make api      # serves the API and the built dashboard at http://127.0.0.1:8000
```

For UI development use `make api` in one terminal and `make web-dev` in another
(http://127.0.0.1:5173, proxied to the API). `make web-test` type-checks and runs the unit tests.

Pages: landing, dashboard, repositories (register, scan, history, export), findings (search,
sort, filters), finding detail (code excerpt, assessment, standards, recipes), usage graph,
migration planner (preconditions, diff preview, approve and verify with a confirmation),
verification results (steps, tests, environment, evidence downloads), reports and CBOM, settings.

- Every number and table comes from the API. The only fixtures are in `src/test/` and are used
  by unit tests alone.
- Repository content (code, diffs, paths) is rendered as text, never as HTML, and the served
  page carries a Content-Security-Policy that allows only same-origin scripts.
- Fonts are bundled; the dashboard makes no third-party requests.
- The settings page is read-only: configuration is changed through environment variables.
  GitHub integration and the AI provider are shown as not available because they are not built.

### GitHub pull requests

A migration whose verification PASSED can be opened as a pull request through a GitHub App you
create (permissions: Contents and Pull requests read/write, Metadata read). Setup, including how
to make a test repository, is in `docs/security/github-app.md`.

```bash
.venv/bin/kyberlift github status
.venv/bin/kyberlift github pr <repo> --patch-dir <dir> --evidence evidence.json --github-repo owner/name [--approve]
```

Without `--approve` the command only prints the pull-request description. Kyberlift checks that
the default branch holds exactly the verified code, creates one new branch and one commit, and
opens the pull request. It never merges, never reuses an existing branch and never changes
settings. With a webhook secret configured, `/api/v1/github/webhook` records reviews, merges and
closures made by people on GitHub.

### AI explanations (optional, off by default)

```bash
.venv/bin/kyberlift explain ./examples/go/classical-ecdh --finding <finding id> [--include-code]
```

Always prints the deterministic analysis. If `KYBERLIFT_AI_PROVIDER` and `KYBERLIFT_AI_MODEL` are
set, it adds an advisory AI explanation (also on each finding page in the dashboard). Supported:
any OpenAI-compatible endpoint, including a local model, and the Anthropic API. Code is only sent
when asked for, and never to an external service unless `KYBERLIFT_AI_ALLOW_CODE_TO_EXTERNAL` is
set. AI never rates risk, chooses algorithms or writes patches. Details, including prompt-injection
handling, are in `docs/security/ai-assistant.md`.

Exit codes for `scan`: `0` nothing rated CRITICAL/HIGH/MEDIUM/UNKNOWN, `1` findings need attention
(`--exit-zero` to suppress), `2` invalid usage or target, `3` scan could not complete.

The JSON schema is in `docs/api/scan-result.schema.json`.

## Layout

```
go/analyzer/            Go AST analyzer (stdlib only) and its tests
packages/kyberlift/     Python package: schema, scanner, cbom, risk_engine, crypto_graph, recipe_engine,
                        migration_planner, patch_engine, verifier, github_integration, ai_assistant, api, cli
apps/web/               React + TypeScript + Vite + Tailwind dashboard
infrastructure/migrations/  Alembic migrations
examples/go/            synthetic fixtures with '// want:' labels + expected-findings.json
tests/                  pytest unit and integration tests; tests/benchmark/cases holds the labelled benchmark
scripts/                label builder, benchmark, secret scan, demo
docs/                   architecture decisions, security documents, benchmark, JSON schema
```

## Configuration

See `.env.example`. `KYBERLIFT_GO_ANALYZER` points at a prebuilt analyzer binary; otherwise it is
built from `go/analyzer` on first use and cached in `~/.cache/kyberlift`.

## Security notes

The scanner reads source files only, does not follow symlinks, and bounds file size and count.
Fixtures use synthetic data and keys generated at runtime. Do not commit secrets; `.env` is ignored.
`make audit` checks dependencies for known vulnerabilities (pip-audit, npm audit, govulncheck when
installed) and tracked files for credentials; CI runs it on every push. The project's own security
review, with open findings, is `docs/security/security-review.md`. `make benchmark` measures the
scanner on 36 labelled repositories.
