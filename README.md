<div align="center">

<img src="docs/assets/banner.svg" alt="Kyberlift — find the cryptography in your Go, Python and Java code; upgrade Go safely, with proof, before quantum computers break it" width="100%">

<br>

<img src="https://img.shields.io/badge/status-pre--release%200.6.0-F2A65A?style=flat-square" alt="status: pre-release 0.6.0">
<img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+">
<img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+">
<img src="https://img.shields.io/badge/detection-measured%20on%20244%20labelled%20repos-6FE3C4?style=flat-square" alt="detection: measured on 244 labelled repositories, misses published">
<img src="https://img.shields.io/badge/pull%20requests-never%20merged%20for%20you-6C8CE8?style=flat-square" alt="pull requests are never merged for you">
<img src="https://img.shields.io/badge/licence-MIT-8FA3C4?style=flat-square" alt="MIT licence">

</div>

Kyberlift reads your source code, points at the cryptography that will not survive the arrival of
quantum computers, explains why each one matters, and — where there is a safe, known fix — writes
the change, tests it, and opens a pull request for a person to review. **It never merges anything,
and it never edits your repository behind your back.**

---

## Why this exists

Almost everything encrypted on the internet today is protected by one of two kinds of maths: RSA
or elliptic curves. A large enough quantum computer would break both. No such machine exists yet,
and nobody knows exactly when one will.

That sounds like tomorrow's problem. It isn't, for one reason:

![Two timelines. Traffic encrypted today with a classical key exchange is recorded and becomes readable once a quantum computer arrives. The same traffic encrypted with a hybrid key exchange stays unreadable.](docs/assets/threat.svg)

Encrypted traffic can be **recorded today and decrypted later**. Anyone who stores it now can come
back to it when the hardware arrives, so any data that must stay secret for years — medical
records, contracts, state secrets, long-lived credentials — is already exposed. The industry calls
this *harvest now, decrypt later*.

The replacement maths is ready. In 2024 the US standards body NIST published algorithms designed to
resist quantum attacks, and Go has shipped one of them (ML-KEM) in its standard library since
version 1.24. A modern TLS connection can use **both** the old and the new method at once, so it
stays compatible with everything that hasn't upgraded yet.

The hard part was never the maths. It is finding every place in a codebase that needs changing,
knowing which changes are safe, and proving a change didn't break anything. **That is what
Kyberlift does.**

---

## How it works

![Five stages: scan, plan, patch, verify, pull request. A person approves before a patch is written and again before a pull request is opened.](docs/assets/pipeline.svg)

Here is a real change Kyberlift proposes, from an example repository it ships with:

```diff
- cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
+ cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
```

One line. The quantum-resistant method goes first; the old one stays behind it, so anything that
doesn't support the new method still connects exactly as before. Kyberlift then writes tests that
open real TLS connections to prove both of those claims, and runs them.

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

Every finding carries a stable id, the exact line, what it is, why it matters, and what to do next.
Nothing is guessed: when Kyberlift cannot determine something, it says so instead of assuming.

---

## The same thing in a browser

![A 40-second walkthrough of the dashboard: two repositories are registered and scanned, the findings table is filtered by language, a finding is opened, the TLS recipe's diff is previewed and approved, and verification finishes with every step passed.](docs/assets/demo.gif)

```bash
make web && make api      # http://127.0.0.1:8000
```

![The Kyberlift dashboard: counts of repositories, findings and verifications, findings grouped by risk level, and a table of recent scans.](docs/assets/dashboard.png)

Every number comes from a real scan stored in the database — nothing on this page is a sample. The
screenshots show three of the bundled examples, including `examples/polyglot`, a small made-up
service written in Go, Python and Java (`kyberlift scan examples/polyglot`).
The findings table is searchable and filterable, and each row opens the code, the assessment, and
the migration options for that finding:

![The findings table for three repositories, one of them written in Go, Python and Java: algorithm, purpose, file and line, and risk level for each finding.](docs/assets/findings.png)

---

## What works today

| ✅ Works | 🚧 Not yet |
|---|---|
| Scanning **Go** source code, and **Python** and **Java** for detection only (find and report; no automatic fixes) | Any other language; fixes for Python or Java |
| Go: RSA, DSA, ECDSA, Ed25519, ECDH, X.509, TLS settings and TLS 1.2 cipher suites, JWT signing methods, `net/http` TLS, SSH, NaCl box, post-quantum code, and key methods such as `key.Sign(...)` followed across the files of a package. Python: `cryptography`, PyCryptodome, PyJWT and python-jose, PyNaCl, paramiko keys and connections, `ssl`, TLS opened by `requests` and `urllib3`. Java: the standard JCA factories (`KeyPairGenerator`, `Signature`, `Cipher`, `KeyAgreement`, `KEM`), TLS contexts and named groups, OkHttp, jjwt, Nimbus and auth0 JWT, part of Bouncy Castle | Go: methods reached through generic types, function-typed fields, or structs returned by another package. Python: methods on key objects, JWT algorithms held in class attributes. Java: names in constants of other files or set in constructors, `HttpsURLConnection` — [all listed](docs/benchmark.md) |
| Automatic fixes for **TLS key exchange** and the Go version it needs | Certificates and signatures, which need standards the ecosystem hasn't finished adopting |
| Verifying a patch by really building and testing the code | Doing that on *your* repositories without extra setup — it needs the [sandbox](docs/security/sandbox.md) (Docker with gVisor), which is tested under gVisor in CI but has had no outside review |
| CLI, web dashboard, HTTP API, accounts and roles, GitHub pull requests, and background jobs with live progress | Single sign-on, cancelling a running job |

**Measured, not claimed.** 244 small labelled repositories, in seven sets. Across all of them the
scanner raised **three false alarms** (three in Java). Two are "not resolved" on a line where a
reviewer can read the answer; the third reports an algorithm name where a constant is defined, in
another file, instead of where it is used. None of them reports cryptography that is not there. It has also been
run on 14 well-known open-source projects, with every finding sampled and every miss traced:
[`docs/real-world-trial.md`](docs/real-world-trial.md).

What it misses is published too. Each language has a held-out set, written after the latest
detection changes and scored once, never tuned against. On the current ones the Go scanner finds
**78%** of what a reviewer would mark, the Python analyzer **91%** and the Java analyzer **80%**.
Read these with care: this round's sets mix new shapes of the patterns just fixed with ordinary
code and negatives, so they are less adversarial than the earlier Go sets, which were built to defeat
the scanner and scored 40%, 40%, 36% and 38% when new (Python's earlier sets 56% and 69%, Java's 50%
and 59%). The same project wrote the scanner and the sets. On the regression sets it finds
**100%**. Every individual miss is named in
[`docs/benchmark.md`](docs/benchmark.md), and the test suite checks those numbers so they cannot
drift from the code — including a test that fails if the held-out set ever stops finding
weaknesses, so the measure cannot quietly turn into a victory lap.

> [!IMPORTANT]
> Kyberlift is not certified, validated, or audited by anyone, and a clean scan does **not** prove a
> codebase is free of quantum-vulnerable cryptography — only that Kyberlift's rules found nothing in
> the files they could read. Known security gaps are written down openly in
> [`docs/security/security-review.md`](docs/security/security-review.md).

---

## Quick start

### Option 1: Docker, nothing else to install

Works on Linux and on Macs with Intel or Apple silicon. Run these three commands in the folder you
want to scan:

```bash
docker volume create kyberlift-data
docker run --rm -it -v kyberlift-data:/data ghcr.io/narendarreddyk7-beep/kyberlift:latest \
  kyberlift users add admin --role admin
docker run -d --name kyberlift -p 127.0.0.1:8000:8000 \
  -v kyberlift-data:/data -v "$PWD":/workspaces/project:ro \
  -e KYBERLIFT_WORKSPACES=/workspaces:/app/examples \
  --read-only --tmpfs /tmp:rw,exec,size=1g,mode=1777 \
  --tmpfs /home/kyberlift:rw,exec,size=1g,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges \
  ghcr.io/narendarreddyk7-beep/kyberlift:latest
```

The second command asks you to choose a password. Then open http://127.0.0.1:8000, sign in as
`admin`, and register `/workspaces/project` (your folder, mounted read-only) or one of the bundled
examples, such as `/app/examples/polyglot`. Stop it with `docker rm -f kyberlift`; your scans stay
in the `kyberlift-data` volume.

### Option 2: from source

You need **Python 3.12+** and **Go 1.24+**. For the dashboard, also **Node.js 22+**.

```bash
make setup      # creates a local environment and installs Kyberlift
make demo       # runs the whole pipeline on a bundled example
```

`make demo` needs no network, no credentials and no accounts. It takes a few seconds, ends with
`verification status: PASSED`, and leaves everything it produced in `./demo-output`: the findings,
the inventory, the risk report, the plan, the patch, the generated tests and the evidence report.

### Scan your own code

```bash
.venv/bin/kyberlift scan /path/to/your/go/project
```

That is read-only — it parses files and never builds or runs anything. For risk ratings that
reflect your situation, and a migration plan:

```bash
.venv/bin/kyberlift report /path/to/your/go/project --data-sensitivity confidential --exposure internet
.venv/bin/kyberlift plan   /path/to/your/go/project
```

Risk depends on context, so Kyberlift asks for it rather than inventing it. Without context it
gives baseline ratings and tells you which facts are missing.

| Command | What you get |
|---|---|
| `scan` | Every crypto usage it recognises, with risk and next steps |
| `cbom` | A standard inventory file (CycloneDX) for auditors and other tools |
| `report` | A readable risk assessment, in Markdown or JSON |
| `graph` | How files, operations, algorithms and libraries connect |
| `plan` | Which findings have a safe fix, and what the fix would change |
| `patch` | The diff, an undo diff and generated tests — never applied to your files |
| `verify` | Builds and tests the patch, then writes an evidence report |
| `explain` | A deeper explanation of one finding (optionally with AI help) |
| `github pr` | Opens a pull request for a verified change |
| `users` | Accounts and per-repository permissions for the dashboard |

Run `.venv/bin/kyberlift --help`, or any command with `--help`, for the full details.

### On every pull request (GitHub Action)

```yaml
# .github/workflows/kyberlift.yml
name: kyberlift
on: [pull_request, push]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: narendarreddyk7-beep/kyberlift@v0.6.0
```

On a pull request it compares the change with its base and fails only when the change **adds**
quantum-vulnerable or unresolved cryptography, so existing RSA does not block anyone. Findings
appear in the job summary, as annotations on the changed lines, and in GitHub code scanning. Inputs,
outputs and examples: [`docs/github-action.md`](docs/github-action.md).

### Run it with Docker

```bash
docker compose build
docker compose run --rm api kyberlift users add alice --role admin
docker compose up -d                       # http://127.0.0.1:8000
```

The container runs as a non-root user with a read-only filesystem, no special privileges, and your
code mounted read-only. Because it listens on a network address, it refuses to start until you have
created an account (or set an API token). See [`docs/deployment.md`](docs/deployment.md).

---

## The rules it follows

Enforced in code and covered by tests, not just promised in a document:

🔒 **Your repository is never modified.** Patches are built in a private temporary copy.

✋ **Nothing is applied without approval.** Writing a patch requires approving the exact plan it
implements, and a plan made for an older version of your code is rejected.

🚫 **Nothing is merged, ever.** Kyberlift creates one branch and one pull request. A person decides
the rest.

📐 **No invented cryptography.** It points to published NIST standards and to what Go's standard
library actually ships. Algorithm choices come from recipes written and reviewed by people.

🤖 **The AI never decides anything.** AI explanations are optional, off by default and advisory. AI
never rates risk, picks algorithms or writes patches.

🔍 **No false confidence.** Every report states what it could not determine, and no check is
reported as passed unless it actually ran.

---

## Documentation

| Document | What's in it |
|---|---|
| [`docs/user-guide.md`](docs/user-guide.md) | Every command and option, the HTTP API, accounts and roles, integrations |
| [`docs/github-action.md`](docs/github-action.md) | Running Kyberlift on every pull request |
| [`docs/deployment.md`](docs/deployment.md) | Running it on a laptop, in Docker, or on a shared server |
| [`docs/architecture/overview.md`](docs/architecture/overview.md) | How the pieces fit together |
| [`docs/architecture-decisions.md`](docs/architecture-decisions.md) | Why it is built this way (32 recorded decisions) |
| [`docs/security/security-review.md`](docs/security/security-review.md) | The project's own security review, including open problems |
| [`docs/benchmark.md`](docs/benchmark.md) | Detection accuracy, with every miss listed |
| [`docs/real-world-trial.md`](docs/real-world-trial.md) | Results on 14 well-known open-source projects |
| [`docs/security/github-app.md`](docs/security/github-app.md) | Setting up GitHub pull requests |
| [`docs/security/risk-model.md`](docs/security/risk-model.md) | Exactly how risk levels are calculated |
| [`recipes/README.md`](recipes/README.md) | The migration recipes and their preconditions |
| [`CHANGELOG.md`](CHANGELOG.md) · [`PROGRESS.md`](PROGRESS.md) | What changed, and what is tested |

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
built, started and exercised end to end.

---

<details>
<summary><b>Glossary</b> — plain-language definitions of the terms used above</summary>

<br>

**Key exchange** — how two computers that have never met agree on a secret key, in the open, without
anyone listening being able to work it out. This is the part quantum computers threaten most
urgently, because recorded conversations can be unlocked later.

**Harvest now, decrypt later** — recording encrypted traffic today in order to decrypt it once
quantum computers exist. The reason this is urgent now rather than later.

**Post-quantum cryptography (PQC)** — encryption designed to stay secure even against quantum
computers. It runs on ordinary hardware today.

**ML-KEM** — the post-quantum key exchange method standardised by NIST in 2024, developed under the
name Kyber. Go ships it as `crypto/mlkem`.

**Hybrid key exchange** — doing the old and the new key exchange together and combining the results,
so the connection is safe if *either* one holds. `X25519MLKEM768` is the hybrid Go uses: X25519 is
the classical half, ML-KEM-768 the post-quantum half.

**TLS** — the protocol behind the padlock in your browser, and behind most encrypted connections
between services.

**CBOM (Cryptographic Bill of Materials)** — a standard, machine-readable inventory of all the
cryptography a system uses. An ingredients list, for auditors and other tools.

**Finding** — one place in your code where Kyberlift recognised cryptography, with its risk rating
and recommended next step.

**Recipe** — a pre-written, human-reviewed description of one specific migration: what it changes,
when it is safe, how to test it, and how to undo it.

</details>

---

## Licence

[MIT](LICENSE). Use it, change it, ship it — just keep the copyright notice.

<div align="center">
<br>
<sub>Kyberlift is pre-release software. It is not certified, validated or independently audited,<br>
and is meant as an aid to human review rather than a replacement for it.</sub>
</div>
