# Security review (Phase 11)

This is the project's own review of Kyberlift at the end of Phase 11 (package version 0.1.0). It is not an independent audit or
a penetration test, and it is not a certification of any kind. It records what was checked, what
was found, what was fixed, and what risk remains, so that an operator can decide whether Kyberlift
fits their environment.

## Scope

The HTTP API and dashboard (`packages/kyberlift/api`, `apps/web`), the CLI, the Go analyzer, the
patch and verification engines, the GitHub App integration and the optional AI assistant.
Out of scope: the operator's host, reverse proxy, database server and GitHub organisation settings.

## Method

- Read every API route and checked who may call it and on which repository (34 routes, including
  the four account routes, plus the auth endpoints and the webhook).
- Wrote tests for each protection (`tests/integration/test_auth.py`, `test_users_cli.py`) and
  confirmed they fail when the check is removed (the per-repository check was disabled
  temporarily: 3 tests failed; restored).
- Ran `make audit`: `pip-audit` (Python dependencies), `npm audit` (dashboard dependencies), the
  repository secret scan (`scripts/scan_secrets.py`) and, where installed, `govulncheck` for the
  Go analyzer.
- Compared password hashing with the OWASP Password Storage Cheat Sheet.

Not done: fuzzing, load testing, a review by someone outside the project, a test against a
real GitHub organisation (one personal-account pull request was tested live) or a real AI model,
browsers other than the one used in development.

## Assets and threats

| Asset | Threat | Main controls |
|---|---|---|
| Source code of registered repositories | Read by someone without access; sent to an outside service | Per-repository roles; 404 for repositories a user has no grant on; AI off by default and code never sent to an external provider without an operator setting and a per-request choice |
| The host running the API | Path traversal, symlink escape, running untrusted code | Workspace allow-list re-checked on every use after resolving symlinks; patch workspace skips symlinks and secret-like files; code is executed only for Kyberlift's own fixtures, identified by content hash |
| GitHub repositories | Unwanted branches or pull requests; merges | Operator role on the repository plus an explicit approval field; installation token scoped to one repository and three permissions; refs created, never updated; Kyberlift never merges |
| Accounts and sessions | Password guessing, session theft, cross-site requests, DNS rebinding | scrypt hashes; login throttling; HttpOnly SameSite=Strict cookie storing only a random token whose SHA-256 is kept server-side; required request header on writes; Host allow-list |
| Secrets (API token, GitHub key, AI key) | Leak through logs, the repository or the browser | Environment variables and a key file with permission check; logs carry method, path, status and timing only; secret scan in CI; the dashboard keeps an API token in sessionStorage only and never in the URL |

## Findings

| # | Finding | Severity | Status |
|---|---|---|---|
| 1 | Before this phase the API had a single shared token and no per-repository authorisation: anyone with the token could read and change every repository. | High | Fixed: accounts with viewer, operator and admin roles; per-repository grants enforced on every route; tests for each role |
| 2 | Without a token, the API trusted every caller (local mode). On a multi-user machine any local user can use it. | Medium | Accepted for single-user laptops and documented. Local mode ends as soon as the first account exists, and `kyberlift serve` refuses a non-loopback address while in local mode |
| 3 | A web page on another site could make the browser send state-changing requests to `127.0.0.1:8000`. | High | Fixed: writes need the `X-Kyberlift-Request` header, which a cross-site page cannot add without a CORS preflight that is refused; session cookie is SameSite=Strict |
| 4 | DNS rebinding: a hostile domain resolving to 127.0.0.1 could read API responses. | High | Fixed: requests whose Host is not in `KYBERLIFT_ALLOWED_HOSTS` (default: loopback names) get 400 |
| 5 | Password hashing used scrypt N=2^14, r=8, p=1, below the OWASP minimum (N=2^17, r=8, p=1 or an equal-cost variant). | Medium | Fixed: N=2^14, r=8, p=5 (OWASP's 16 MiB variant). Parameters are stored per hash, so they can be raised later |
| 6 | The body-size limit relied on `Content-Length`; a chunked request without it bypassed the limit. | Medium | Fixed: requests with a body must declare `Content-Length` (411 otherwise); 2 MB limit (5 MB for the webhook) |
| 7 | Error responses for unknown ids and for forbidden repositories differed, so ids could be probed. | Low | Fixed: no grant answers 404 exactly like a missing record |
| 8 | Workspace paths were visible to every caller in `/settings`. | Low | Fixed: shown to admins only |
| 9 | Login throttling is in memory, per process, keyed by username and client address. It resets on restart and does not stop guessing spread across many usernames, and each attempt costs about 0.2 s of CPU. | Medium | Open. Put the API behind a reverse proxy with request rate limits when it is reachable from a network |
| 10 | Scans, previews and verification ran inside the request. Large repositories tied up a request worker, which was a denial-of-service lever for any operator. | Medium | Mitigated: they now run in a background job queue with one worker, so the API stays responsive. Still open: no per-user quota on queued jobs and no cancellation, so an operator can fill the queue. Per-file, file-count and step time limits still apply |
| 11 | The session cookie is not marked Secure by default, because the default deployment is plain HTTP on loopback. | Medium when exposed | Mitigated: `kyberlift serve` warns when listening on a network address without `KYBERLIFT_COOKIE_SECURE=true`; serve over HTTPS in that case |
| 12 | Audit events are rows in the same database the API writes to; an admin with database access can change them. | Low | Accepted and documented. Ship the API logs to a separate store if tamper evidence is needed |
| 13 | Verification executes code from the repository. | High | Mitigated when the sandbox is configured (`docs/security/sandbox.md`): gVisor or Kata runtime required, no network, read-only source, unprivileged user, resource limits, dependencies fetched without the code. Without a sandbox such runs are BLOCKED. The hardening tests pass in CI under gVisor (job `sandbox-gvisor`, required) and under `runc`. Open: Kata and macOS hosts are untested. The dependency download step has unrestricted egress unless the operator supplies a firewalled network. No external review. |
| 14 | The secret scan covers a handful of token formats only. | Low | Accepted; it is a guard against mistakes. Use a dedicated scanner such as gitleaks for broader coverage |
| 15 | Python and Java files from the scanned repository are read inside the scanning process. | Low | Mitigated: Java is only tokenized by a linear scanner that never raises (tested with broken input); Python: `ast.parse` only, never import or exec (tested with a file that would leave a marker if run); 1 MiB file limit; recursion and memory errors are caught and reported as parse errors. Open: a crafted file can still cost CPU time within those limits, and there is no per-scan time limit. |

Dependency results at the time of writing: `pip-audit` reported no known vulnerabilities in the
installed Python packages and `npm audit` reported 0 vulnerabilities. `govulncheck` could not be
run in the development environment (the Go module proxy was unreachable); CI installs and runs it.
Re-run `make audit` before each release: these results describe one day.

## Configuration checklist for a network deployment

1. Create an admin account: `kyberlift users add NAME --role admin`.
2. Serve over HTTPS (a reverse proxy is fine) and set `KYBERLIFT_COOKIE_SECURE=true`.
3. Set `KYBERLIFT_ALLOWED_HOSTS` to the exact names clients use (and the name GitHub uses for
   webhooks, if enabled).
4. Leave `KYBERLIFT_CORS_ORIGINS` empty unless a separate front end needs it.
5. Rate-limit `/api/v1/auth/login` at the proxy.
6. Keep `KYBERLIFT_WORKSPACES` as narrow as possible.
7. Grant users viewer access first; give operator only where they will run scans and previews.
8. Run `make audit` and keep dependencies current.
