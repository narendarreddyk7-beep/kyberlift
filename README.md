# Kyberlift

**Find the cryptography in your Go code, and upgrade it safely before quantum computers break it.**

Kyberlift reads your source code, points at the places that will not survive the arrival of
quantum computers, explains why each one matters, and — where there is a safe, known fix —
writes the change, tests it, and opens a pull request for a person to review. It never merges
anything, and it never edits your repository behind your back.

---

## Why this exists

Almost everything encrypted on the internet today is protected by one of two kinds of maths:
RSA or elliptic curves. A large enough quantum computer would break both. No such machine exists
yet, and nobody knows exactly when one will.

That sounds like tomorrow's problem. It isn't, for one reason: **encrypted traffic can be
recorded today and decrypted later.** Anyone who stores the traffic now can come back to it when
the hardware arrives. So any data that must stay secret for years — medical records, contracts,
state secrets, long-lived credentials — is already exposed. The industry calls this
*harvest now, decrypt later*.

The replacement maths is ready. In 2024, the US standards body NIST published new algorithms
designed to resist quantum attacks, and Go has shipped one of them (ML-KEM) in its standard
library since version 1.24. A modern TLS connection can use **both** the old and the new method
at once, so it stays compatible with everything that hasn't upgraded yet.

The hard part was never the maths. It is finding every place in a codebase that needs changing,
knowing which changes are safe to make, and proving that a change didn't break anything.
**That is what Kyberlift does.**

---

## What it does

```
   your code
       │
       ▼
   1. SCAN ──────────▶ findings: what crypto you use, where, and how risky it is
       │               (also exports an inventory and a usage graph)
       ▼
   2. PLAN ──────────▶ which findings have a known safe fix, and what would change
       │
       ▼  ← a person approves this exact plan
   3. PATCH ─────────▶ a diff, an undo diff, and freshly written tests
       │               (made in a private copy; your files are untouched)
       ▼
   4. VERIFY ────────▶ builds and runs the code before and after, proves the tests
       │               actually catch the change, writes an evidence report
       ▼  ← a person approves again
   5. PULL REQUEST ──▶ one new branch, one commit, opened on GitHub for review
                       (Kyberlift never merges)
```

Here is a real change Kyberlift proposes, from the example repository it ships with:

```diff
- cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
+ cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
```

One line. The new quantum-resistant method goes first; the old one stays behind it, so servers
and clients that don't support the new method still connect exactly as before. Kyberlift then
writes tests that open real TLS connections to prove both of those statements, and runs them.

### What a finding looks like

```
[HIGH] TLS key exchange groups: P-256  (TLS_CONFIGURATION)
  id         KLF-651c39b486f2451c   rule go-tls-explicit-classical-groups
  location   client.go:8
  evidence   CONFIGURATION crypto/tls.Config.CurvePreferences   confidence HIGH
             |     cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
  quantum    QUANTUM_VULNERABLE
  what       A crypto/tls configuration restricts key exchange to classical elliptic-curve groups.
  why        CurvePreferences is set explicitly to classical groups only (P-256). An explicit
             list replaces Go's defaults, so the hybrid post-quantum group is never offered and
             recorded sessions are exposed to harvest-now-decrypt-later.
  next step  Review why the list is pinned. If peers allow it, add a hybrid group such as
             X25519MLKEM768 while keeping a classical fallback (recipe 'go-tls-pq-readiness';
             see 'kyberlift plan') and verify with a handshake test. The group actually
             negotiated always depends on the remote peer.
```

(Line breaks added here to fit the page; otherwise this is exactly what the command prints.)

Every finding carries a stable id, the exact line, what it is, why it matters, and what to do
next. Nothing is guessed: if Kyberlift cannot determine something, it says so instead of
assuming.

---

## Status, in plain terms

This is **version 0.1.0, an early pre-release**. It is honest about what it can and cannot do.

| Works today | Not yet |
|---|---|
| Scanning **Go** source code | Any other language |
| Finding RSA, ECDSA, Ed25519, ECDH, X.509 certificates, TLS settings, and existing post-quantum code | Crypto reached through methods and interfaces, JWT libraries, and some other patterns (all listed in `docs/benchmark.md`) |
| Automatic fixes for **TLS key exchange** and the Go version it needs | Certificates and signatures — those need standards the ecosystem hasn't finished adopting |
| Verifying a patch by really building and testing it | Doing that for *your* repositories: today it runs only on Kyberlift's bundled examples, until a security sandbox is built |
| A command line tool, a web dashboard, an HTTP API, accounts and roles, and GitHub pull requests | Background jobs (large scans tie up the web request), single sign-on |

**Measured quality.** On 36 small test repositories written specifically to probe the scanner
— including cases it was expected to miss — it correctly found 37 of 46 crypto uses and raised
1 false alarm. That is **97% precision and 80% recall**. Every single miss is listed by name in
`docs/benchmark.md`. The numbers are checked by the test suite, so they cannot drift from the code.

**What Kyberlift is not.** It is not certified, validated, or audited by anyone. A clean scan does
not prove a codebase is free of quantum-vulnerable cryptography — it only means Kyberlift's rules
found nothing in the files it could read. Known security gaps are written down openly in
`docs/security/security-review.md`.

---

## Quick start

You need **Python 3.12+** and **Go 1.24+**. For the dashboard, also **Node.js 22+**.

```bash
make setup      # creates a local environment and installs Kyberlift
make demo       # runs the whole pipeline on a bundled example
```

`make demo` needs no network, no credentials, and no accounts. It takes a few seconds and ends
with `verification status: PASSED`, leaving every artifact it produced in `./demo-output`:
the findings, the inventory, the risk report, the plan, the patch, the generated tests, and the
evidence report.

### Scan your own code

```bash
.venv/bin/kyberlift scan /path/to/your/go/project
```

That is read-only: it parses files and never builds or runs anything. Then, to get risk ratings
that reflect your situation, and a plan:

```bash
.venv/bin/kyberlift report /path/to/your/go/project --data-sensitivity confidential --exposure internet
.venv/bin/kyberlift plan   /path/to/your/go/project
```

Risk depends on context, so Kyberlift asks for it rather than inventing it. Without context it
gives baseline ratings and tells you which facts are missing.

| Command | What it gives you |
|---|---|
| `scan` | Every crypto usage it recognises, with risk and next steps |
| `cbom` | A standard inventory file (CycloneDX) you can hand to auditors or other tools |
| `report` | A readable risk assessment, in Markdown or JSON |
| `graph` | How files, operations, algorithms and libraries connect |
| `plan` | Which findings have a safe fix, and what the fix would change |
| `patch` | The actual diff, an undo diff, and generated tests — never applied to your files |
| `verify` | Builds and tests the patch, then writes an evidence report |
| `explain` | A deeper explanation of one finding (optionally with AI help) |
| `github pr` | Opens a pull request for a verified change |
| `users` | Accounts and per-repository permissions for the dashboard |

Run `.venv/bin/kyberlift --help`, or any command with `--help`, for the full details.

### The dashboard

```bash
make web        # build it once
make api        # then open http://127.0.0.1:8000
```

The same workflow with a browser instead of a terminal: repositories, findings you can search
and filter, a risk report, the usage graph, a migration planner with a diff preview, verification
results, and evidence you can download.

On your own machine it just opens. To share it with other people, create accounts
(`kyberlift users add alice --role admin`) and read `docs/deployment.md` first — it covers HTTPS
and the handful of settings that matter once it leaves your laptop.

### Run it with Docker

```bash
docker compose build
docker compose run --rm api kyberlift users add alice --role admin
docker compose up -d                       # http://127.0.0.1:8000
```

The container runs as a non-root user, with a read-only filesystem, no special privileges, and
your code mounted read-only. Because it listens on a network address, it refuses to start until
you have created an account (or set an API token).

---

## The rules it follows

These are enforced in code and covered by tests, not just promises in a document:

- **Your repository is never modified.** Patches are built in a private temporary copy.
- **Nothing is applied without approval.** Writing a patch requires approving the exact plan it
  implements; a plan made for an older version of your code is rejected.
- **Nothing is merged, ever.** Kyberlift creates one branch and one pull request. A person
  decides the rest.
- **No invented cryptography.** It points to the published NIST standards and to what Go's
  standard library actually ships. Algorithm choices come from recipes written and reviewed by
  people.
- **The AI never decides anything.** AI explanations are optional, off by default, and advisory.
  AI never rates risk, picks algorithms, or writes patches.
- **No false confidence.** Every report states what it could not determine, and every generated
  test result is real — Kyberlift does not claim a check passed unless it ran.

---

## Documentation

| Document | What's in it |
|---|---|
| `docs/user-guide.md` | Every command and option, the HTTP API, accounts and roles, integrations |
| `docs/deployment.md` | Running it on a laptop, in Docker, or on a shared server |
| `docs/architecture/overview.md` | How the pieces fit together |
| `docs/architecture-decisions.md` | Why it is built this way (22 recorded decisions) |
| `docs/security/security-review.md` | The project's own security review, including open problems |
| `docs/benchmark.md` | Detection accuracy, with every miss listed |
| `docs/security/github-app.md` | Setting up GitHub pull requests |
| `docs/security/risk-model.md` | Exactly how risk levels are calculated |
| `recipes/README.md` | The migration recipes and their preconditions |
| `CHANGELOG.md` | What changed in each release |
| `PROGRESS.md` | What is done, what isn't, and how each part was tested |

---

## Development

```bash
make help           # list every command
make lint           # formatting and type checks
make test           # Go and Python tests
make web-test       # dashboard tests
make benchmark      # detection accuracy (fails if the published numbers are stale)
make audit          # secret scan and dependency vulnerability checks
```

```
go/analyzer/                Go code reader (standard library only, parses but never runs code)
packages/kyberlift/         the main program: scanner, risk engine, recipes, patch engine,
                            verifier, GitHub and AI integrations, API, command line
apps/web/                   the dashboard (React + TypeScript)
examples/go/                small example repositories used by tests and the demo
tests/                      unit, integration and benchmark tests
docs/                       everything above
```

Every push runs the full suite on GitHub: all tests on the current Go release and again on the
oldest supported one (1.24), against both SQLite and PostgreSQL, plus a container image that is
built, started, and exercised end to end.

---

## Glossary

Plain-language definitions of the terms used above.

**Key exchange** — how two computers that have never met agree on a secret key, in the open,
without anyone listening being able to work it out. This is the part quantum computers threaten
most urgently, because recorded conversations can be unlocked later.

**Harvest now, decrypt later** — recording encrypted traffic today in order to decrypt it once
quantum computers exist. The reason this is urgent now rather than later.

**Post-quantum cryptography (PQC)** — encryption designed to stay secure even against quantum
computers. It runs on ordinary hardware today.

**ML-KEM** — the post-quantum key exchange method standardised by NIST in 2024, developed under
the name Kyber. Go ships it as `crypto/mlkem`.

**Hybrid key exchange** — doing the old and new key exchange together and combining the results,
so the connection is safe if *either* one holds. `X25519MLKEM768` is the hybrid Go uses: X25519
is the classical half, ML-KEM-768 the post-quantum half.

**TLS** — the protocol behind the padlock in your browser, and behind most encrypted connections
between services.

**CBOM (Cryptographic Bill of Materials)** — a standard, machine-readable inventory of all the
cryptography a system uses. Like an ingredients list, for auditors and other tools.

**Finding** — one place in your code where Kyberlift recognised cryptography, with its risk
rating and recommended next step.

**Recipe** — a pre-written, human-reviewed description of one specific migration: what it
changes, when it is safe, how to test it, and how to undo it.

---

Kyberlift is pre-release software. It is not certified, validated, or independently audited,
and it should be used as an aid to human review rather than a replacement for it.
