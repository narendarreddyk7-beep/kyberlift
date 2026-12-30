# Changelog

## Unreleased

### Changed
- Less noise. A file that imports a crypto library and does nothing recognised with it is now one
  line per library in the text report and the Markdown summary, and hidden on the dashboard until
  "Show library imports" is ticked; the JSON output still lists every file. On jjwt the text
  report goes from 1,222 such entries to nine lines.
- A Go map of three or more TLS 1.2 cipher suites (a name lookup table) is one LOW finding,
  `go-tls-cipher-suite-table`, instead of a HIGH finding per entry: a table of what can be
  configured is not a configured preference. Slices keep a finding per entry. In the real-world
  trial projects this removes 46 HIGH findings from Traefik and 24 from smallstep certificates;
  Caddy's real default list is unchanged.
- Code scanning alerts are titled with what was found ("An RSA key pair is generated
  (quantum-vulnerable)") instead of a generic rule name.

### Added
- A test recomputes every detection number in the README and on the website from the benchmark,
  so a published figure cannot go stale.

## 0.5.0 — 2026-12-29 (pre-release)

### Added
- A GitHub Action (`uses: narendarreddyk7-beep/kyberlift@<tag>`): scans every push and pull
  request, fails a pull request only when it adds quantum-vulnerable or unresolved cryptography,
  and shows findings in the job summary, as annotations on the changed lines and in GitHub code
  scanning. See `docs/github-action.md`.
- `kyberlift scan` formats `sarif` and `markdown`, and the options `--baseline` (only findings that
  are new since an earlier scan), `--skip-test-code`, `--fail-on` and `--link-base`.

### Fixed
- `kyberlift scan --help` and the text report said "Go"; the scanner reads Go, Python and Java.

## 0.4.0 — 2026-12-29 (pre-release)

Found by running 0.3.0 on 14 well-known open-source projects (`docs/real-world-trial.md`).

### Added
- pyOpenSSL TLS contexts (`SSL.Context`) are reported, with how to check the OpenSSL version
  pyOpenSSL actually uses.
- Keys read from encoded data: Go `x509.ParsePKCS1PrivateKey`, `ParsePKCS1PublicKey`,
  `ParseECPrivateKey` and their `Marshal` counterparts; Python `load_pem_private_key` and the other
  `cryptography` key loaders, and pyOpenSSL `load_privatekey`.
- Spring Security's `SignatureAlgorithm` enum and `JwsAlgorithms` constants, which set the defaults
  for tokens Spring applications issue.
- Java signature names (`"SHA256withRSA"`) and RSA cipher transformations (`"RSA/ECB/OAEPPadding"`)
  written as string literals, as MEDIUM-confidence references: certificate signers, enums and
  constants that were missed before.
- `docs/real-world-trial.md`: the projects, how findings and misses were checked, what was fixed and
  what was not.

### Fixed
- Python files in a `test`/`tests` folder, and Java files in a `testsuite` module or a Maven or
  Gradle test source set, were labelled as product code and rated as such.
- The skipped-folder list repeated the Go analyzer's skips for every language, so a Python package
  such as Certbot's `_internal` was listed as ignored although it had been scanned. Each entry now
  says which analyzers skipped it.
- `KeyFactory.getInstance("RSA")` was labelled key generation; it converts an existing key, so its
  purpose is now unknown.

### Changed
- The benchmark counts keys read from encoded data and algorithm names written as strings as
  labelled cryptography, in every set (ADR-031). Python held-out recall is now 0.69 (one label added
  and found). Java held-out precision is 0.77, down from 0.83: an instance field's algorithm name is
  now reported where the field is defined, because the field is still not followed to its use.
- Analyzer versions are 0.3.0.

## 0.3.0 — 2026-11-14 (pre-release)

### Added
- A published container image, `ghcr.io/narendarreddyk7-beep/kyberlift`, for linux/amd64 and
  linux/arm64, with build provenance and an SBOM. Each release builds it, starts it hardened, scans
  the three-language example and verifies a TLS patch before anything is pushed.
- A project website (`site/`, deployed with GitHub Pages) and a recorded walkthrough of the
  dashboard in the README.
- A contributing guide, a security policy, issue forms for missed detections, bugs and features,
  and a pull request template.

### Fixed
- Verification in the container was blocked with "the original source does not build" when the
  home directory was a tmpfs owned by root, as the documented `docker run` command mounted it:
  Go could not create its build cache. The command now mounts it writable, as
  `docker-compose.yml` always did, and verification falls back to a private Go cache when the
  default one cannot be written. Found by the release check before any image was published.

Found by driving the dashboard in a browser from a fresh install:
- The findings table put Risk, Confidence and Status off-screen on a laptop; Risk is now the first
  column and long file paths wrap at slashes.
- Labels such as "Tls configuration" now keep acronyms ("TLS configuration").
- Two repositories could be registered with the same name (or a blank one); names are now unique,
  case-insensitively, and trimmed.
- The usage graph named the repository by an internal id instead of its name.
- The repository page labelled the file count "Go files" although it counts every language.
- The approval dialog and the verification report still said only bundled examples can be
  verified, which stopped being true when the sandbox was added.
- `kyberlift --version` did not exist.

### Changed
- Go detection, third round: type assertions, keys from channels, nested struct fields, method
  values, exported struct fields of other packages in the same module, `x509.ParsePKCS1PrivateKey`
  and `ParseECPrivateKey` results, SSH `KeyExchanges` and `HostKeyAlgorithms` set by assignment or
  in a literal, and NaCl sign. Held-out recall 0.38 (new set), precision 0.86.
- Python detection, second round: aliases assigned once, star imports, the `Crypto`/`Cryptodome`
  fallback import, pyOpenSSL key generation, `set_ciphers`, PKCS#1 v1.5 padding passed to
  `sign`/`decrypt`, and `paramiko.SSHClient.connect` with a key. Held-out recall 0.67 (new set).
- Java detection, second round: algorithm names built by concatenation or a conditional, static
  imports of JWT constants, `HttpClient` and Apache `SSLContexts`, `jdk.tls.namedGroups` set as a
  system property, and more Bouncy Castle classes. Held-out recall 0.59 (new set).
- Every rule any analyzer can emit is now checked to have a risk policy; two Python rules were
  missing one and showed "No classification policy exists".

## 0.2.0 — 2026-11-14 (pre-release)

Background jobs, a verification sandbox proven under gVisor, a second Go detection round, and
detection-only scanning for Python and Java.

### Changed (breaking)
- `POST /api/v1/scans`, `/migrations/preview` and `/migrations/{id}/verify` now answer `202` with
  a job instead of `201` with the result. Poll `/api/v1/jobs/{id}`, then fetch the scan, migration
  or verification named by `result_kind` and `result_id`. The CLI is unaffected.

### Added
- `examples/polyglot`: a small three-language example. README banner and screenshots updated.
- Java scanning, detection only: JCA factories (`KeyPairGenerator`, `KeyFactory`, `Signature`,
  `Cipher`, `KeyAgreement`, `KEM`), `SSLContext`, `setNamedGroups`, jjwt/Nimbus/auth0 JWT constants
  and part of Bouncy Castle. Token-level, no JDK needed, no recipes. Held-out precision 0.82,
  recall 0.50.
- Python scanning, detection only: `cryptography`, PyCryptodome, PyJWT, python-jose, PyNaCl,
  paramiko keys, python-ecdsa, `ssl` and post-quantum libraries. Parsed with `ast`, never run.
  No Python recipes: findings go to expert review. Held-out precision 0.90, recall 0.56.
- Detection: key types are now followed across the files of a package, through embedded structs,
  type aliases, slices, maps and the results of local functions and methods. New rules for TLS 1.2
  cipher suites, NaCl box and SSH (public-key authentication, explicit key exchange lists).
  Held-out recall on a fresh probe set is 0.36 with no false alarms; see `docs/benchmark.md`.
- Verification sandbox for repositories other than the bundled examples: gVisor or Kata runtime
  required, no network, read-only source, limits, dependencies fetched without the code. Off
  until `KYBERLIFT_SANDBOX_IMAGE` is set. `kyberlift sandbox check`, `kyberlift worker`.
  See `docs/security/sandbox.md` for what has and has not been tested.
- Background job queue with live progress in the dashboard (`/api/v1/jobs`, migration 0004).
- Detection of key methods (`key.Sign(...)`), `crypto.Signer` variables, dot imports,
  `crypto/dsa`, JWT signing-method constants and `net/http` TLS entry points.
- A held-out benchmark set; the previous one is now a regression set.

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
- Scanner benchmark on 70 labelled repositories in three sets (`make benchmark`), dependency and secret
  audit (`make audit`).

### Fixed after the first live GitHub run
- `kyberlift github status` reports whether the key file is usable; `configured` requires it.
- A 404 from GitHub's installation lookup now says which setup step is missing (permissions,
  installation, repository selection).
- Setup guide updated for GitHub's current app pages; `scripts/github_diagnose.py`.

### Fixed after the first CI run on GitHub
- `make setup` and the container image upgrade pip first: CI's Python created environments with
  pip 25.0.1, which has known vulnerabilities, and `make audit` failed.
- CI runs the tests and the audit on the current stable Go (govulncheck now needs Go 1.26 or newer,
  and Go 1.24 no longer receives fixes); a separate job keeps testing the Go 1.24 minimum.
- The container image uses Go 1.27 instead of Go 1.24.
- CI actions updated to versions that run on Node.js 24.

### Known limitations
- Go only. Method calls through interfaces, dot imports, `net/http` TLS defaults, JWT and SSH
  libraries and `crypto/dsa` are not detected (`docs/benchmark.md`).
- Verification runs only on bundled examples until a sandbox exists.
- Scans and verification run inside the HTTP request; no job queue.
- Not yet run: a live AI model, the CI workflow (the container was built and verified on macOS
  arm64 only). One live GitHub pull request was opened; webhooks are untested.
