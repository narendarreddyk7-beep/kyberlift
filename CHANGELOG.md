# Changelog

## 0.1.0 — 2026-11-12 (first pre-release)

Not certified, validated or independently audited. See `PROGRESS.md` for what was tested and
`docs/security/security-review.md` for open security items.

### Added
- Go scanner: RSA, ECDSA, Ed25519, ECDH, X25519, elliptic curves, X.509, TLS key exchange
  groups (explicit, default, hybrid, unresolved), `MaxVersion`, ML-KEM (standard library and
  CIRCL) and ML-DSA (CIRCL). Static analysis only; nothing is built or run.
- CycloneDX 1.7 CBOM export validated against the official schema.
- Deterministic risk model with context, Markdown and JSON reports, usage graph.
- Migration planner with two recipes (`go-tls-pq-readiness`, `go-toolchain-pq-readiness`),
  preconditions and states.
- Patch engine: isolated copy, nine static checks, unified and rollback diffs, generated
  handshake regression tests, approval by plan id.
- Verifier for bundled examples: baseline and patched builds, vet, tests, handshake checks,
  evidence report.
- HTTP API with SQLite or PostgreSQL, Alembic migrations, audit events.
- Accounts with viewer, operator and admin roles and per-repository grants; Host allow-list,
  cross-site request protection, login throttling, size limits.
- Web dashboard.
- GitHub App pull requests for verified migrations (never merges); signed webhooks.
- Optional AI explanations (OpenAI-compatible or Anthropic), off by default.
- Container image, Docker Compose file, deployment guide, end-to-end demo (`make demo`).
- Scanner benchmark on 36 labelled repositories (`make benchmark`), dependency and secret
  audit (`make audit`).

### Known limitations
- Go only. Method calls through interfaces, dot imports, `net/http` TLS defaults, JWT and SSH
  libraries and `crypto/dsa` are not detected (`docs/benchmark.md`).
- Verification runs only on bundled examples until a sandbox exists.
- Scans and verification run inside the HTTP request; no job queue.
- Not yet run: a live GitHub App, a live AI model, the CI workflow (the container was built and
  verified on macOS arm64 only).
