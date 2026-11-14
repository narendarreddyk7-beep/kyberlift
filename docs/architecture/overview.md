# Architecture overview

Kyberlift is a Python application with a Go helper and a React dashboard. Everything runs in one
process except the Go analyzer and the Go commands used during verification, which are started
as subprocesses.

```
                         ┌──────────────────────── kyberlift (Python) ─────────────────────────┐
 Go repository ──read──▶ │ scanner ──▶ findings ──▶ risk_engine ──▶ report                     │
 (read-only)             │   │  └─ runs go/analyzer (Go AST, no build)  ├─▶ cbom (CycloneDX 1.7)  │
                         │   │                                          └─▶ crypto_graph          │
                         │   └─▶ migration_planner + recipe_engine ──▶ plan (plan id)           │
                         │                    │  person approves the plan id                    │
                         │                    ▼                                                 │
                         │        patch_engine (private copy) ──▶ diff, rollback, tests         │
                         │                    ▼                                                 │
                         │        verifier (private copies, go build/vet/test) ──▶ evidence     │
                         │                    ▼  person approves the pull request               │
                         │        github_integration (GitHub App) ──▶ branch + PR (never merge) │
                         │                                                                      │
                         │  ai_assistant (optional): explains findings, never decides           │
                         │  api (FastAPI) + database ◀── dashboard (React)   cli (Typer)        │
                         └──────────────────────────────────────────────────────────────────────┘
```

## Components

| Package | Responsibility |
|---|---|
| `go/analyzer` | Parses Go files with `go/parser` (standard library only), applies the rule tables and emits JSON. Also rewrites a `CurvePreferences` list and checks gofmt for the patch engine. Never builds or runs the scanned code. |
| `scanner/java_analyzer.py` | Detection-only analyzer for Java: tokenizes `.java` files and reads JCA algorithm names from string literals. Not a parser; no JDK needed. No recipes. |
| `scanner/python_analyzer.py` | Detection-only analyzer for Python: parses `.py` files with `ast` (never runs them) and resolves names through each file's imports. No recipes. |
| `scanner` | Walks the repository with limits (size, count, no symlinks, skipped directories), runs the analyzer, applies the Python policy that turns raw matches into findings with ids, purposes and baseline risk. |
| `risk_engine` | Deterministic risk model (`docs/security/risk-model.md`): baseline plus the context you supply (data sensitivity, exposure, signature lifetime). |
| `cbom` | CycloneDX 1.7 export, validated against the bundled official schema before writing. |
| `crypto_graph` | Repository → file → operation → algorithm → library graph with confirmed or inferred edges. |
| `recipe_engine`, `migration_planner` | Recipes are JSON definitions with preconditions; the planner evaluates them against scan facts and assigns migration states. The plan id is a hash of what would change. |
| `patch_engine` | Copies the source into a private directory, applies one recipe transformation, runs nine static checks, produces unified and rollback diffs and generated regression tests. Requires the approved plan id to write files. |
| `verifier` | Runs builds, vet and tests on baseline and patched copies, but only for code byte-identical to a bundled example (content-hash trust gate). Produces the evidence report. |
| `github_integration` | GitHub App authentication, repository-scoped installation tokens, branch/commit/PR creation through the Git Data API, webhook signature checks. |
| `ai_assistant` | Optional explanations from an OpenAI-compatible or Anthropic model, with code-sharing controls and output checks. |
| `api` | FastAPI routes, accounts and roles, request protections, SQLAlchemy models, Alembic migrations, serving the dashboard. |
| `cli` | The same operations from the command line, plus account and database administration. |
| `apps/web` | React dashboard. Every value it shows comes from the API. |

## Data

Stored in the database (SQLite or PostgreSQL): repositories, scan runs, findings, migration plans,
patch runs (with diffs), verification runs, evidence artifacts, pull requests, audit events,
users, sessions (hashed tokens) and repository grants. Findings and patches contain excerpts of
source code, so the database is as sensitive as the repositories themselves.

Not stored: repository contents beyond those excerpts, secrets (they come from environment
variables and files), and AI prompts or responses (returned to the caller only; the audit log
keeps the provider, model, whether code was sent, and a hash of the input).

## Trust boundaries

1. **Scanned source** is untrusted input. It is parsed, never built or executed, except bundled
   examples during verification and, when configured, other code inside the sandbox
   (`docs/security/sandbox.md`).
2. **Users** reach the API through accounts, roles and per-repository grants; browsers are
   additionally constrained by the Host allow-list, the required request header and SameSite
   cookies.
3. **GitHub** receives only the files of a verified patch, using a token limited to one
   repository; webhooks are accepted only with a valid signature.
4. **AI providers** receive finding metadata, and code only when the operator allows it and the
   request asks for it. Their output is advisory text, checked for contradictions with the
   deterministic analysis.

Decisions behind this structure are recorded in `docs/architecture-decisions.md`.
