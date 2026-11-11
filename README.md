# Kyberlift

Discovers cryptographic usage in source code and helps plan reviewable migrations to
post-quantum cryptography.

**Status: early pre-release.** The Go scanner, CLI, CycloneDX CBOM export, risk report, usage graph and migration planning work. Patch generation,
migration planning, patching, verification, API, dashboard and GitHub integration are
not built yet (see `PROGRESS.md`). Kyberlift is not certified, validated or audited, and a
clean scan does not show that a codebase is free of quantum-vulnerable cryptography.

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
No type information (method calls on keys such as `key.Sign(...)` or `crypto.Signer` are not
resolved; dot-imports are not resolved); `tls.Config` values built without a composite literal;
cipher suites; SSH, JWT and other libraries; dependencies and vendored code; non-Go languages;
runtime configuration. Skipped: `vendor`, `node_modules`, `testdata`, `third_party`, directories
starting with `.` or `_`, symlinks, and files over 1 MiB (configurable).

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

Exit codes for `scan`: `0` nothing rated CRITICAL/HIGH/MEDIUM/UNKNOWN, `1` findings need attention
(`--exit-zero` to suppress), `2` invalid usage or target, `3` scan could not complete.

The JSON schema is in `docs/api/scan-result.schema.json`.

## Layout

```
go/analyzer/            Go AST analyzer (stdlib only) and its tests
packages/kyberlift/     Python package: schema, scanner, cbom, risk_engine, crypto_graph, recipe_engine,
                        migration_planner, cli
examples/go/            synthetic fixtures with '// want:' labels + expected-findings.json
tests/                  pytest unit and integration tests
docs/                   architecture decisions, JSON schema
```

## Configuration

See `.env.example`. `KYBERLIFT_GO_ANALYZER` points at a prebuilt analyzer binary; otherwise it is
built from `go/analyzer` on first use and cached in `~/.cache/kyberlift`.

## Security notes

The scanner reads source files only, does not follow symlinks, and bounds file size and count.
Fixtures use synthetic data and keys generated at runtime. Do not commit secrets; `.env` is ignored.
