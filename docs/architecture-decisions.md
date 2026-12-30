# Architecture decisions

Each entry records the decision, why, and the source it was checked against.
"Verified" means checked in this repository's development sessions on the date shown.

## ADR-001 — Go analyzer uses `go/parser` only (2026-11-11)
The analyzer is a standalone Go program using only the standard library. It parses
source text and never builds, type-checks, downloads or executes scanned code, so it
is safe to run on untrusted repositories and works on code that does not compile.
Trade-off: no type information. Package-qualified calls are resolved through each
file's import table (aliases and local shadowing handled); method calls on values
(`priv.ECDH(pub)`) can only be matched heuristically and are marked
`HEURISTIC_METHOD_CALL` with MEDIUM confidence. A `go/types` pass is a later option.

## ADR-002 — Analyzers emit facts, Python applies policy
Language analyzers output raw findings (rule, location, symbol, evidence, assumptions).
`kyberlift.scanner.policy` adds quantum relevance, baseline risk and next steps, and
`kyberlift.schema` is the single shared model. New languages only need a new analyzer.

## ADR-003 — Post-quantum standards referenced
* FIPS 203, ML-KEM (final, 2024-08-13): key encapsulation; parameter sets ML-KEM-512/768/1024.
  https://csrc.nist.gov/pubs/fips/203/final
* FIPS 204, ML-DSA (final, 2024-08-13): digital signatures. https://csrc.nist.gov/pubs/fips/204/final
* FIPS 205, SLH-DSA (final, 2024-08-13): stateless hash-based signatures. https://csrc.nist.gov/pubs/fips/205/final

Consequence: KEMs are only ever suggested for key establishment / encryption findings and
signature schemes only for signature findings (enforced by tests in `tests/unit/test_policy.py`).

## ADR-004 — Go TLS facts the TLS rules depend on
Source: https://pkg.go.dev/crypto/tls (page showed go1.27.4) and https://go.dev/doc/godebug.
* `Config.CurvePreferences`: an empty list means the default; order is ignored.
* From Go 1.24 the default includes the `X25519MLKEM768` hybrid; from Go 1.26 also
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
* Setting `CurvePreferences` explicitly, or `GODEBUG=tlsmlkem=0` (and `tlssecpmlkem=0` from 1.26),
  disables the default hybrids.
* Default GODEBUG values follow the main module's `go.mod` `go` line; `godebug` lines in go.mod and
  `//go:debug` directives override them.

**Verified locally** with Go 1.24.7: the same default client/server handshake negotiated
`X25519` with `go 1.22` in go.mod and `X25519MLKEM768` with `go 1.24`. This is why a default
TLS config is rated HIGH under a pre-1.24 go line and LOW from 1.24.

Open item for Phase 6: `tls.ConnectionState.CurveID` is not available in Go 1.24 (the experiment
read an internal field by reflection). Handshake verification should use a toolchain that exposes
the negotiated group publicly; confirm the exact release before building the verifier.

## ADR-005 — Post-quantum libraries recognised
* `crypto/mlkem` (standard library; `GenerateKey768/1024`, `NewEncapsulationKey768/1024`,
  `NewDecapsulationKey768/1024`). https://pkg.go.dev/crypto/mlkem
* The reviewed standard-library docs list no public ML-DSA or SLH-DSA package.
* Cloudflare CIRCL (BSD-3-Clause): `kem/mlkem/mlkem{512,768,1024}`, `sign/mldsa/mldsa{44,65,87}`.
* Not shipped: a CIRCL SLH-DSA rule. The package path could not be confirmed in this
  environment (Go module proxy unreachable), so it is omitted rather than guessed.

## ADR-006 — Baseline risk levels
Documented in `packages/kyberlift/scanner/policy.py`. Key establishment and public-key encryption
are HIGH (harvest-now-decrypt-later), signatures MEDIUM, undetermined purpose or configuration
UNKNOWN, post-quantum and import-only INFORMATIONAL. Nothing is rated CRITICAL without context
(data sensitivity, exposure), which arrives with the Phase 3 risk engine.

## ADR-007 — Stable finding fingerprints
`sha256(rule | relative path | symbol | whitespace-normalised evidence | occurrence index)`.
Independent of line numbers and scan id, so findings deduplicate across scans and survive
unrelated edits above them. Moving or editing the statement itself yields a new id.

## ADR-008 — Packaging
One Python distribution, `kyberlift`, with sub-packages under `packages/kyberlift/` (instead of
ten separately installed packages) and a console script. `cmd/kyberlift` is a thin launcher.

## ADR-009 — Labels are independent of the scanner
Expected results are written by hand as `// want: <rule>` comments beside fixture code and
compiled into `examples/go/expected-findings.json` by a script that never runs the scanner.

## ADR-010 — CycloneDX 1.7 CBOM mapping (2026-11-11)
Schema: `bom-1.7.schema.json` plus `cryptography-defs.schema.json`, `spdx.schema.json`,
`jsf-0.82.schema.json` from https://github.com/CycloneDX/specification (schema/), bundled
unmodified so validation works offline. Validation uses `jsonschema` (Draft 7, as the schema
declares) with the four files registered by `$id`; Kyberlift additionally checks bom-ref
uniqueness and that dependency references resolve.

Mapping, using only fields that exist in the schema:
* finding -> component `type: cryptographic-asset` with `cryptoProperties.assetType`
  `algorithm`, `protocol` or `certificate`.
* `algorithmProperties`: `primitive` (signature / pke / key-agree / kem / combiner / unknown),
  `algorithmFamily` and `ellipticCurve` (enum values from cryptography-defs), `padding`,
  `parameterSetIdentifier`, `cryptoFunctions`, `nistQuantumSecurityLevel`.
* `nistQuantumSecurityLevel` is 0 for classical public-key algorithms (the schema defines 0 as
  "none of the categories are met") and the FIPS 203/204 category for ML-KEM / ML-DSA parameter sets.
* source locations -> `evidence.occurrences` (`location`, `line`, `symbol`, `additionalContext`).
* TLS config -> `protocolProperties.type: tls`; its groups are algorithm components linked through
  `dependencies[].dependsOn`.
* everything Kyberlift-specific -> `properties` named `kyberlift:*`.

Modelling choices that are judgement calls, not mandated by the spec:
* Hybrid TLS groups (X25519MLKEM768 etc.) use primitive `combiner` with the security level of
  their ML-KEM component.
* Plain "RSA" key generation has no `algorithmFamily` (the enum only has scheme-specific RSA
  families) and primitive `unknown`.
* `protocolProperties.version` and `cipherSuites` are omitted because they are not determined.
* Lifecycle phase is `pre-build` (source analysis).

## ADR-011 — Recipes: declarative definition plus coded precondition checks (2026-11-11)
A recipe is a JSON document (all fields required by the spec, plus `applies_to_rules`, `version`
and `references`) and a Python checker that evaluates each documented precondition against scan
facts. A check answers SATISFIED, NOT_SATISFIED or UNKNOWN; a precondition with no implemented
check is UNKNOWN. Plan state follows from the checks: any NOT_SATISFIED -> BLOCKED, otherwise any
UNKNOWN -> NEEDS_CONTEXT, otherwise READY_FOR_REVIEW.

* `go-tls-pq-readiness` adds `tls.X25519MLKEM768` (not the Go 1.26 SecP hybrids) because it is the
  group available from the minimum supported go line, 1.24. Existing classical groups are kept.
* `go-toolchain-pq-readiness` raises the go line to exactly 1.24, the smallest change that turns
  the default hybrid on; choosing a newer release is left to the reviewer.
* A `CurvePreferences` assignment (`cfg.CurvePreferences = ...`) is NEEDS_CONTEXT because the
  MaxVersion of the receiving config is not resolved.

## ADR-012 — Migration state machine
`migration_planner/states.py` lists every allowed transition. Verified is reachable only through
PATCH_PREPARED and VERIFICATION_PENDING, PULL_REQUEST_OPENED only from VERIFIED, MERGED only from
APPROVED. Kyberlift itself never performs the APPROVED -> MERGED step.

## ADR-013 — Toolchain recipe writes `go 1.24.0`, not `go 1.24` (2026-11-11)
Go 1.21 introduced toolchain switching. When the `go` line is a two-part language version and
the local toolchain is older, early 1.21/1.22 toolchains try to download a toolchain literally
named `go1.24`, which does not exist ("toolchain not available"); this was fixed in 1.21.11 and
1.22.4. A three-part `go 1.24.0` avoids it on every toolchain and means the same language version.
Sources: https://golang.org/issue/65568, https://go.googlesource.com/website/+show/HEAD/_content/doc/toolchain.md
(toolchain names: `go1.21.0`, `go1.22.0`; `go1.21` and `go1.22` are not).

## ADR-014 — Patch engine (Phase 5)
* The Go rewrite is a single text insertion located with go/ast, done by the same analyzer
  binary (`kyberlift-go-analyzer rewrite-tls-groups`) so the edit and the scanner agree on
  positions. The binary returns text; Python writes it into the isolated workspace only.
* A gofmt-formatted file is reformatted after the insertion and the result is accepted only if
  it differs from the bare insertion in whitespace alone. An unformatted file is never reformatted.
* The engine refuses: keyed list elements, non-literal lists, fixed-size arrays, numeric group ids,
  `_test.go` files, files that do not parse, credential-like file names, symlinks, paths that
  leave the workspace, and any file not listed in the plan.
* Approval is a plan id. The plan id is a hash over the repository id and every planned item's
  finding, recipe version and state, so any change to the source that affects the plan voids it.
* `git` is used only to verify that the diff and rollback apply, in a private directory with
  global/system git configuration disabled. HEAD is read from `.git` files directly, because
  running git inside an untrusted repository can execute commands from its configuration.
* Generated tests use loopback TCP, not `net.Pipe`: after a TLS 1.3 HelloRetryRequest both sides
  may write simultaneously, which deadlocks an unbuffered pipe (observed: 20 s timeout on the
  client-side fallback case).
* Generated tests infer the negotiated group without private API (works on Go 1.24): the test
  peer supports exactly one group, so a successful TLS 1.3 handshake proves that group was used.

## ADR-015 — Intra-file tracking of tls.Config values (scanner 0.2.0, schema 1.1)
A `cfg.CurvePreferences = ...` or `cfg.MaxVersion = ...` assignment is linked to the `tls.Config`
literal `cfg` was bound to, when `cfg` is bound exactly once in the file (parser-resolved
identifiers only). A literal whose groups are *always* replaced by a later statement in the same
block is no longer reported; a conditional replacement keeps both findings and rates the literal
UNKNOWN. A configuration received as a parameter is `declared-type`: its MaxVersion is unknown,
so the TLS recipe is NEEDS_CONTEXT for it. `MaxVersion` values are evaluated when they are
`tls.VersionXXX` constants or integer literals; anything else makes the TLS-1.3 precondition UNKNOWN.

## ADR-016 — Verifier (Phase 6)
* Execution is gated by content, not by path or flag: the source tree's hash must equal that of a
  bundled fixture. This keeps "external code execution disabled" true even when a fixture is copied
  elsewhere, and makes the gate impossible to bypass from the CLI.
* The original is verified first. If it does not build or its tests already fail, the run is
  BLOCKED rather than FAILED, because the failure cannot be attributed to the patch.
* The generated tests are also run on the original. The hybrid handshake tests must fail there
  (`tests-detect-the-change`); otherwise passing them afterwards proves little and the run is PARTIAL.
* "Existing tests" is NOT_RUN (optional) when the project has none; it is never reported as passed.
* Behaviour preservation is a differential check: each generated Snapshot test logs the TLS
  settings; before and after may differ only in CurvePreferences (TLS recipe) or not at all
  (toolchain recipe).
* The evidence report is the verification record itself (no separate evidence store yet).
* The run environment is reduced (GOPROXY=off, GOTOOLCHAIN=local, CGO_ENABLED=0, private TMPDIR)
  but is explicitly not a sandbox. Other code runs only in the sandbox of ADR-025.

## ADR-017 — Backend API and database (Phase 7)
* One FastAPI application created by a factory (`create_app(settings)`), so tests run the real app
  against a temporary SQLite file migrated with the real Alembic migrations. A test asserts that
  the migrations produce exactly the SQLAlchemy model schema.
* SQLite is the default for local use; PostgreSQL is selected with `KYBERLIFT_DATABASE_URL` and the
  optional `postgres` extra. JSON columns hold the full scan, plan, patch and verification
  documents; the columns needed for filtering are also stored relationally.
* The API code is under `packages/kyberlift/api` (not `apps/api`) so it is installed with the package.
* Work is synchronous inside the request. A job queue is deferred until scans of real repositories
  need it; no message broker is introduced.
* "Preview" stores a plan row and a preview patch row. "Verify" regenerates the patch with the
  approved plan id and refuses if its hash differs from the preview, so what is verified is what
  was reviewed.
* Authentication is one optional shared bearer token, compared in constant time. This is enough to
  protect a single-user deployment; accounts, roles and per-repository permissions are Phase 11.
* Request logs are JSON lines with method, path, status and duration only: no query strings,
  bodies or headers.

## ADR-018 — Web dashboard (Phase 8)
* React 19, TypeScript, Vite, Tailwind 4, react-router. No component library, chart library or
  state library: tables, a hand-drawn SVG graph and a small `useApi` hook cover the ten pages.
* Design: deep navy with a restrained palette where colour means something. Severity colours are
  used only for severity and always next to the word; violet is reserved for "unknown" so it is
  never read as "low"; teal marks post-quantum and passed states. IBM Plex Sans/Mono are bundled
  so no request leaves the origin. The landing page leads with a real diff the tool produced.
* The API serves `apps/web/dist` when it exists (single process locally) with a strict CSP;
  API routes keep priority and unknown `/api/` paths return the JSON 404.
* The UI never computes or invents figures: the dashboard endpoint counts stored rows, with
  findings taken from each repository's latest completed scan so repeated scans do not double count.
* The finding page shows surrounding source lines only when the file still matches the scan;
  otherwise it shows the stored snippet and says why.
* The settings page is read-only by design. Editing server configuration from a browser would
  need authentication and authorisation that do not exist until Phase 11.
* Checked in a real browser: the full register, scan, preview, approve, verify flow was run in
  headless Chrome against a live API. That run found two bugs the unit tests missed (a dialog
  opened twice, and a global link colour overriding component colours); both are fixed.

## ADR-019 — GitHub App integration (Phase 9)
Sources: GitHub Docs "Generating a JSON Web Token (JWT) for a GitHub App", "Generating an
installation access token for a GitHub App", "Validating webhook deliveries" (fetched 2026-11-12).
* App JWT: RS256, `iat` 60 s in the past for clock drift, `exp` 9 minutes ahead (GitHub's maximum is
  10), `iss` = client ID or app ID (GitHub now recommends the client ID). PyJWT with `cryptography`.
* Installation token: `GET /repos/{owner}/{repo}/installation`, then
  `POST /app/installations/{id}/access_tokens` with `repositories: [name]` and only
  contents:write, pull_requests:write, metadata:read. Tokens are not assumed to have a fixed
  length (GitHub began rolling out a longer stateless format in April 2026). Kept in memory only.
* `X-GitHub-Api-Version: 2022-11-28`, the version shown in GitHub's current examples.
* Changes are written with the Git Data API (blobs, tree, commit, create ref) rather than the
  contents API, so all files land in one commit and an existing branch is never updated:
  creating a ref that exists fails with 422 and Kyberlift stops.
* Before writing, every changed file on the default branch must hash to the verified original,
  and the patched content is rebuilt locally from the verified diff and hash-checked, so the pull
  request contains exactly what was verified.
* Files are written with mode 100644; Kyberlift only edits Go source and go.mod.
* Webhooks: HMAC-SHA256 of the raw body compared in constant time; route sits outside the bearer
  token router. Events update only Kyberlift's own records (APPROVED, MERGED, BLOCKED on close).
* Tests run against an in-memory GitHub (`tests/fake_github.py`) that validates the JWT and token
  usage and records every call; a helper asserts no merge, protection or branch endpoint is used.

## ADR-020 — AI assistant (Phase 10)
* Provider-neutral interface with one method, `complete(system, user) -> text`. Two adapters cover
  most options without SDK dependencies: OpenAI-compatible `/chat/completions` (OpenAI, Ollama,
  LM Studio, llama.cpp, vLLM; Ollama's docs confirm the endpoint at `http://localhost:11434/v1/`)
  and Anthropic `/v1/messages` with `x-api-key` and `anthropic-version: 2023-06-01` (Anthropic API
  docs). Plain httpx keeps the request visible and testable.
* No default model and no model names in code: a hard-coded model would go stale and would be a
  choice the operator did not make.
* The AI layer only produces text. Deterministic analysis is computed first, returned alongside,
  and never modified. There is no LLM patch generation (section 10.3 is satisfied by not offering it).
* Local versus external is decided by the URL host being loopback. Code to external providers
  needs an operator flag and a per-request choice.
* Prompt-injection defence: per-request random delimiter, removal of any forged delimiter,
  control/bidi stripping, explicit data-not-instructions system prompt, no tools, text-only rendering,
  and a post-hoc contradiction check against the deterministic purpose. Documented as a heuristic.

## ADR-021 — Accounts, roles and request protections (Phase 11)
* Accounts live in the API's own database (users, sessions, repository_access; migration 0003).
  No external identity provider: Kyberlift is self-hosted and often runs on one laptop. An OIDC
  front end can be added later without changing the role model.
* Three ordered roles. Non-admins act only on repositories they were granted, with the lower of
  their role and the grant, so a viewer with an operator grant stays a viewer. Admin grants do not
  exist; promoting the user is explicit.
* Missing access answers 404, identical to a missing record, so ids cannot be probed.
* Passwords: scrypt from the Python standard library (no new dependency), N=2^14, r=8, p=5,
  OWASP's 16 MiB equivalent of its N=2^17, r=8, p=1 minimum. Minimum length 12, no composition rules.
* Sessions: 32 random bytes in an HttpOnly, SameSite=Strict cookie; only SHA-256 of the value is
  stored, so a database leak does not yield live sessions. Disabling a user or changing a password
  ends their sessions.
* Cross-site request protection by a required custom header rather than tokens in forms: the
  dashboard is a single-page app on the same origin, and a custom header cannot be sent cross-site
  without a CORS preflight that the server refuses.
* Host allow-list instead of relying on loopback binding alone, because DNS rebinding reaches
  loopback services through the browser.
* Local single-user mode is kept for the first-run experience; it ends when the first account
  (which must be an admin) is created, and `serve` refuses network addresses while in it.
* Scanner quality is measured on a separate benchmark set written after the scanner, scored on
  exact file, line and rule. The published counts are checked by the test suite so they cannot
  drift from the code.

## ADR-022 — One container image with the source-tree layout (Phase 12)
* One image holds the API, the built dashboard, the prebuilt Go analyzer and the Go toolchain.
  Separate images for API and dashboard would add a second server and a CORS setup for no
  benefit: the API already serves the dashboard with a strict Content-Security-Policy.
* The Go toolchain is in the image because verification builds and tests Go code. It adds
  size; a scan-only image could drop it later.
* The package is installed in editable mode under `/app`, keeping the source-tree layout,
  because migrations, the dashboard build, the analyzer source and the verification fixtures are
  located relative to it. Packaging them as package data is a possible later cleanup.
* Runtime hardening in Compose: non-root uid 10001, read-only root filesystem with in-memory
  `/tmp` and home, all capabilities dropped, `no-new-privileges`, repositories mounted
  read-only, port published on loopback only. The server refuses to listen on all interfaces
  until an admin account or API token exists.
* Container-specific values (database location, analyzer path, workspace) are set in the
  Compose `environment`, which overrides the shared `.env`, so one `.env` serves both
  `make api` and the container.

## ADR-023 — Types are read off the source, not inferred by a type checker (detection round)
* Many operations are reached through a method (`key.Sign(...)`) rather than a package function,
  so the receiver's type has to be known. The obvious tool is `go/types`.
* `go/types` needs every dependency of the scanned module resolvable. On a repository whose
  modules have not been downloaded it produces partial results, so the same code would yield
  different findings depending on whether `go mod download` had been run. Non-deterministic
  findings are worse than missing ones, and the scanner's premise is that it only parses.
* Instead the analyzer tracks key types syntactically, within one file, from the places a type is
  actually written: parameters, receivers, declarations with an explicit type, struct fields, and
  the documented result types of constructors. A value whose type is not written down is simply
  not tracked, and the allowlist of key types means an unknown type can never produce a finding.
  This is why a local `Sign` method on an unrelated type is not reported.
* Accepted cost at the time: types that cross files, keys in slices or maps, type aliases,
  generics and embedded fields were missed (see ADR-026 for what changed).
* Dot imports are resolved against the file's dot-imported paths, at MEDIUM confidence, and never
  for a name the file declares itself.
* A correct "I cannot evaluate this expression" (`go-tls-unresolved-groups`) counts as a true
  positive in the benchmark. Scoring it as a miss would reward guessing.

## ADR-024 — A database-backed job queue with an in-process worker
* Scans, previews and verifications moved out of the HTTP request. A request validates what it
  can answer immediately and answers `202` with a job; a worker thread does the work.
* The queue is a table, not a broker. Kyberlift is self-hosted and often one container; Redis or
  a separate worker service would double the deployment for a queue that sees a handful of jobs.
* A job is claimed with a conditional `UPDATE ... WHERE status = 'QUEUED'`, which is portable
  across SQLite and PostgreSQL and safe with several workers; a test races three workers over six
  jobs and checks each ran exactly once.
* Validation stays synchronous wherever it is cheap, so mistakes get an immediate, specific HTTP
  error instead of a failed job: access, unknown recipe, unknown finding ids, and a plan id that
  is not the previewed one. Checks that need the work itself (the source changed since the
  preview) are reported on the job. The worker re-checks the workspace allow-list, because the
  list or the directory can change between queueing and running.
* Progress is the worker's current step in words, with a count only when one is real. No
  invented percentages.
* A job found RUNNING at startup belonged to a process that died; it is failed as `interrupted`
  rather than resumed, because a half-run verification cannot be trusted to continue.
* This is a breaking change to three endpoints (201 with the result became 202 with a job),
  acceptable before 1.0 and recorded in the changelog.
* Not done: cancellation, per-user quotas, more than one worker thread by default. The sandbox
  design calls for exactly this narrow queue between the API and whatever runs untrusted code.

## ADR-025 — Verification sandbox
* Untrusted code runs in Docker containers started by `verifier/sandbox.py`, one per command,
  through the `docker` CLI. No new Python dependency and no Docker SDK.
* The runtime must be gVisor or Kata. `runc` is refused in code, not by configuration; the only
  way around it is a constructor argument used by the tests, which the environment, CLI and API
  cannot set. A plain container shares the host kernel, which is not enough for code we did not write.
* The source is mounted read-only. This breaks tests that write next to their sources, but it
  means sandboxed code can never alter the tree that Kyberlift later hashes and patches.
* Build and module caches are size-capped tmpfs volumes held open for the run by an idle
  container, because a bind-mounted host directory cannot be size-limited portably.
* Dependencies are fetched by a step that receives only go.mod and go.sum. Egress filtering for
  that step is left to the operator (a named Docker network); Docker has no portable per-host rule.
* A configured sandbox that cannot start blocks the run, fixtures included: no silent fallback.
* Docker access stays out of the API process by running `kyberlift worker --kinds verify`
  separately; job recovery is per worker name so one process cannot fail another's running jobs.
* Not done: Firecracker, per-user quotas, private modules, cgo.


## ADR-026 — Package-wide type facts and three more rule families (second detection round)
* Still no `go/types`, for the reason in ADR-023. Instead, facts written at package level (struct
  fields, embedded structs, type aliases, declared function and method results) are gathered from
  every file of a package in one directory before any file is analysed. Each file is read with its
  own imports. Facts never cross directories, so a type from another package is still not resolved.
* The scan therefore keeps the accepted sources in memory between the two passes, bounded by the
  existing file-count and file-size limits.
* Also tracked: the element type of a slice, array or map (indexing and `range`), fields promoted
  from embedded structs (shallowest wins, ambiguity resolves to nothing, as in Go), and variables
  of a struct type of the package, not only method receivers.
* Shadowing is respected: a local variable named like a package function, or a defined type
  (`type K rsa.PrivateKey`, which has none of the key's methods), is not resolved.
* A `[]tls.CurveID` literal returned by a helper is reported at MEDIUM confidence with evidence
  type `AST_RETURN_VALUE`; the TLS recipe refuses it, because the list is not in a `tls.Config`.
  This changed one fixture label (`tls-dynamic-groups`), where the scanner now reports a
  classical-only list that the fixture had not labelled.
* New rules: TLS 1.2 cipher suite constants (TLS 1.3 suites name no key exchange and are not
  matched), NaCl box, and `x/crypto/ssh` public-key authentication and explicit `KeyExchanges`.
  An SSH configuration without `KeyExchanges` is not reported: the defaults depend on the library
  version, which the scanner does not know.
* The benchmark's held-out set was moved to the regression set after this work and a new one was
  written and scored once: recall 0.36, against 0.40 for its predecessor when new. Closing the
  measured gaps did not raise the held-out number; that is reported as it is.
* Not done: type assertions, channels, nested non-embedded struct fields, method values,
  cross-package types, `x509.Parse*` results, SSH host key algorithms, `nacl/sign`, SSH fields set
  by assignment. All nine are named misses in `docs/benchmark.md`.

## ADR-027 — Python is scanned in-process with `ast`, detection only
* The Python analyzer is a module of the `kyberlift` package, not a separate binary: the standard
  library already has a parser, and a second toolchain would be unnecessary complexity.
* `ast.parse` never imports or executes the file. It runs in the process that scans, so a hostile
  file can cost time or memory within the 1 MiB file limit; recursion and memory errors are caught
  and reported as parse errors. Files are parsed by the interpreter running Kyberlift, so syntax
  newer than that interpreter is a parse error, not a guess.
* A finding needs a name resolved through the file's own imports to a listed, documented symbol.
  Any name the file binds itself (assignment, parameter, def, class, a second import from another
  place) is treated as shadowed for the whole file. This is deliberately conservative: it misses
  the common `try/except ImportError` fallback import, and never reports a project's own object.
* No type inference: `key.sign(...)` is not resolved. One method name, `set_ecdh_curve`, is unique
  enough to `ssl.SSLContext` to match by name in a file that imports `ssl`, at MEDIUM confidence.
* `ssl` contexts are reported with UNKNOWN risk: the groups come from the OpenSSL the interpreter
  is linked against (hybrid by default from OpenSSL 3.5), which is a fact about the deployment
  machine, not the source.
* No Python recipes and none planned in this step. Rule ids are prefixed `py-`, so the Go recipes
  cannot match them, and the planner sends every Python finding to expert review.
* Measured on a held-out set written afterwards and scored once: precision 0.90, recall 0.56.

## ADR-028 — Java is scanned at token level, detection only
* No Java parser ships with Python, and adding one (a third-party package or a JDK-based helper)
  would bring a dependency or a second toolchain for a detection-only feature. JCA names its
  algorithms in string literals, which a tokenizer can read reliably, so the analyzer tokenizes and
  matches `Class.getInstance("...")`. It is described everywhere as token-level, not as a parser.
* The tokenizer handles comments, string and character literals and text blocks, so code-looking
  text inside them is never matched. An unterminated literal ends the scan and is reported as a
  parse error; findings before that point are kept and marked partial.
* A class is resolved only through the file's imports (by name, one wildcard, or a fully qualified
  name). A name the file declares or imports from elsewhere is never resolved. Without a symbol
  table this cannot see a same-package class shadowing a wildcard import; that is accepted.
* A `String` constant of the same file, assigned once, is followed. Anything else is "not
  statically resolved": reported for the factories that are always public-key, silent for `Cipher`.
  On the held-out set this produced the two false alarms (a concatenation and a ternary).
* `SSLContext` is rated UNKNOWN: named groups come from the JDK at run time (hybrid by default from
  JDK 27, JEP 527) and from `jdk.tls.namedGroups`.
* The shared repository walk moved to `scanner/walk.py`, used by the Python and Java analyzers.
* Verified: the 23 benchmark files that need only the JDK compile with javac 21. Not verified: the
  9 that use third-party libraries were not compiled, and the analyzer has not been run on a real
  Java project.

## ADR-029 — Second detection round for Python and Java
* Python: a name assigned exactly once in the whole file, from something the imports resolve, is
  an alias (to a listed symbol) or an instance (of a resolved class). Any second assignment, any
  parameter, def or class of the same name, or an import of it, still makes it unresolved.
* Python: a star import is followed only for listed symbols and only when one star import provides
  the name. A fallback import between `Crypto` and `Cryptodome` is one library, not a conflict; any
  other fallback (for example between two `jwt` modules) remains unresolved.
* Python: the few method calls matched without a resolved receiver each carry something else that
  settles them: an argument resolved through the imports (`TYPE_RSA`), a receiver assigned from a
  resolved constructor (`SSHClient`), or a method name specific to `ssl` in a file importing `ssl`.
* Java: an argument is evaluated only when it is a literal, a same-file `String` constant, a `+`
  chain of those, or a conditional whose two branches are. Both branches are reported. Anything
  else is still "not statically resolved".
* Java: `System.setProperty("jdk.tls.namedGroups", ...)` is reported at HIGH confidence; it applies
  JVM-wide from the moment it runs.
* A test now extracts every rule id from the three analyzers' sources and fails if any lacks a
  policy entry. It found two (`py-tls-ciphers`, `py-ssh-publickey-auth`).
* Each language's held-out set moved to its development set after this round; new held-out sets
  were written and scored once (Python 0.67, Java 0.59 recall). Not tuned against.

## ADR-030 — Third Go detection round: struct paths and packages of one module
* Still parse-only. The scan now reads the `module` line of each `go.mod` in the tree (a simple line
  parser, not `x/mod`) to give every directory an import path, so a struct declared in one package
  and used in another of the same module has its exported fields resolved. Packages of other
  modules, and anything outside the scanned tree, are still not resolved; unexported fields of other
  packages are never followed.
* Struct-typed fields are recorded as facts, so a path such as `s.keys.signing` is followed, with
  the same promotion rules as embedded fields.
* Type assertions to a concrete key type, channel receives and `range` over a channel resolve the
  key type. A type switch does not: `go/ast` gives each clause's variable its own scope, which the
  analyzer does not model, and that is accepted.
* A method taken as a value on a key of known type is reported where it is taken; the call through
  the value is not traced.
* Only the two `x509` parse functions with one documented key type are listed; the ones returning
  `any` stay unresolved.
* The held-out set was rotated again and the new one scored once: precision 0.86, recall 0.38.


## ADR-031 — Changes from the real-world trial, and a wider label scope
* Version 0.3.0 was run on 14 open-source projects (`docs/real-world-trial.md`). Every change in this
  round comes from that trial; none was made against a benchmark set.
* Keys read from encoded data are now reported: Go's PKCS #1 and SEC 1 functions (which fix the
  algorithm) as `go-x509-parse-key`, and Python's `load_*_key` functions (which do not) as
  `py-key-load`, with an unknown algorithm. PKCS #8 and PKIX functions in Go stay unreported: they
  return `any`, and the result is followed to its use as before.
* pyOpenSSL contexts get their own rule, `py-pyopenssl-context`, because pyOpenSSL usually runs on
  the OpenSSL bundled with `cryptography`, not the system's, so the check to run differs from `ssl`.
* Java string literals that are exactly a standard signature name (`SHA256withRSA`) or an RSA cipher
  transformation (`RSA/ECB/OAEPPadding`) are reported at MEDIUM confidence as `API_REFERENCE`, under
  the same rules as the call they name, once per name per line, and not where a finding on that line
  or the same name elsewhere in the file already reports it. A bare `RSA` is not reported: it is as
  likely a key factory as a cipher. Text that merely contains such a name is not matched.
* Test code is recognised by folder as well as file name: Python `test`/`tests` folders, Java
  `testsuite` modules and Maven or Gradle test source sets.
* Scope of the labels: keys read from encoded data and algorithm names written as strings now count
  as cryptography a reviewer would mark. The scope was applied to every set, held-out ones included,
  by searching all sets for those patterns rather than labelling only where the scanner reported
  something. This added one label to python-held-out and none to java-held-out.
* Accepted consequence: on java-held-out, a field's algorithm name is now reported where the field is
  defined, because the field is still not followed to its use. That is scored as a false alarm, and
  java-held-out precision falls from 0.83 to 0.77. The benchmark test allows such a false alarm only
  in the same file and under the same rule as a missed label.

## ADR-032 — A GitHub Action that gates on new findings only
* The Action is a composite action at the repository root, so `uses: owner/kyberlift@tag` installs
  exactly that tag's source; there is no separate image or package to keep in step. It cannot be
  listed on GitHub Marketplace from this repository, which has workflows; a thin wrapper repository
  is the way to list it later.
* It does not change the job's environment: Python is set up without touching `PATH`, and Go is set
  up only when the runner has no Go 1.24 or later.
* On a pull request it scans the head and the base commit and compares fingerprints, which ignore
  line numbers. The default gate fails only on findings the change introduces, at `unknown` or
  above, because a team with existing RSA cannot adopt a check that fails on every run. On other
  events nothing is compared and the check only reports, unless `gate: all`.
* Results go three ways, so private repositories without code scanning still see them: the job
  summary, workflow-command annotations (GitHub shows at most 10 of each kind per step), and a SARIF
  upload that may be refused without failing the check. The gate's failure comes after the upload.
* All decisions are in `kyberlift.cli.ci`, tested like the rest of the package; `action.yml` only
  passes inputs through environment variables, never by interpolating them into shell code.

## ADR-033 — Detection round four, and how its numbers are measured
* The held-out sets that exposed this round's gaps were used to fix them, so they were moved into the
  regression sets (`held-out` to `cases`, `python-held-out` to `python`, `java-held-out` to `java`)
  and no recall is claimed from them. One name clashed and was moved as `ecdh-x25519-2`.
* New held-out sets were written after every fix was in, without running the scanner on them, and
  scored once. The label files were hashed before the first run. Their first score is the published
  one: Go 0.78 recall and 1.00 precision, Python 0.91 and 1.00, Java 0.80 and 0.84.
* These sets mix new shapes of the fixed patterns, ordinary code and negatives. They are less
  adversarial than the earlier Go probes, which were chosen to defeat the scanner, so the jump in Go
  recall overstates the improvement. The same author wrote the fixes and the sets. Both points are
  stated next to the numbers in the README, on the website and in `docs/benchmark.md`.
* Labels follow the existing scope (ADR-031): a reviewer marks the line where an operation happens.
  An algorithm constant defined in one file and used in another is labelled at the use; the scanner's
  report at the definition is scored as a false alarm. The benchmark test that guards the README's
  "nothing reported where there is no cryptography" claim now allows such a report anywhere in the
  same repository, not only the same file, under the rule of a missed label. It still fails on a report
  in a repository with nothing of that rule labelled.
* Go resolution stays syntactic: type-switch variables are typed per use (the parser gives every case
  the same object), type parameters through the instantiation written in the declaration, functions of
  other packages through their declared results, and function literals through their declared results.
  Nothing is inferred from bodies.
* HTTPS clients whose TLS configuration the source does not show (`requests`, `urllib3`, OkHttp) are
  reported because each is a place a TLS key exchange happens, but the Python ones once per file, at
  MEDIUM confidence, so a project with hundreds of calls gets one finding per file, not per call.

