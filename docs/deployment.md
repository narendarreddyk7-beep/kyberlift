# Deploying Kyberlift

Kyberlift is one process: the HTTP API, which also serves the dashboard. It needs a database
(SQLite or PostgreSQL), the Go toolchain (for scanning and verification), and read access to the
repositories it scans. This guide covers three setups, from simplest to most exposed.

| Setup | Who uses it | Authentication | Tested |
|---|---|---|---|
| A. Laptop | one person | none (local single-user mode, loopback only) | yes, on Linux and macOS |
| B. Docker Compose | one person or a small team on one machine | accounts | yes, on macOS (Apple silicon, Colima) |
| C. Shared server | a team over the network | accounts, behind an HTTPS reverse proxy | design only |

Kyberlift does not need, and should not be given, credentials for your source hosting other than
the optional GitHub App described in `docs/security/github-app.md`.

## A. Laptop

```bash
make setup && make web
make api                        # http://127.0.0.1:8000
```

Set `KYBERLIFT_WORKSPACES` to the folder(s) holding the repositories you want to register
(comma-separated, absolute paths). Data is kept in `./kyberlift.db`.

Without accounts anyone who can reach 127.0.0.1 on this machine can use the API. On a machine
shared with other users, create an admin account (`kyberlift users add NAME --role admin`).

## B. Docker Compose

```bash
cp .env.example .env            # then edit: at least KYBERLIFT_HOST_WORKSPACE
docker compose build
docker compose run --rm api kyberlift users add alice --role admin
docker compose up -d
docker compose ps               # STATUS shows (healthy) after about 10 seconds
```

Open http://127.0.0.1:8000 and sign in. Register repositories by their path inside the
container: a repository at `$KYBERLIFT_HOST_WORKSPACE/payments` is `/workspaces/payments`.

What the container does:

- Runs as an unprivileged user (uid 10001) with a read-only root filesystem, no Linux
  capabilities and `no-new-privileges`. Writable places: `/data` (database volume), `/tmp` and the
  user's home (both in memory).
- Mounts your repositories read-only. Kyberlift never writes to them: patches are generated in
  private temporary copies.
- Publishes port 8000 on 127.0.0.1 only.
- Refuses to start until an admin account exists or `KYBERLIFT_API_TOKEN` is set, because inside
  a container it listens on all interfaces.
- Contains the Go toolchain (Go 1.27, set by `GO_VERSION` in the Dockerfile), because verification
  builds and tests Go code. Keep it on a Go release that still receives security fixes.
  `GOTOOLCHAIN=local` stops Go from downloading other toolchains.

Useful commands:

```bash
docker compose logs -f api
docker compose run --rm api kyberlift users list
docker compose run --rm api kyberlift users grant bob --repository payments --role viewer
docker compose down             # stops; data stays in the kyberlift-data volume
```

### PostgreSQL instead of SQLite

Add to `.env`:

```
POSTGRES_PASSWORD=<a long random value>
KYBERLIFT_CONTAINER_DATABASE_URL=postgresql+psycopg://kyberlift:<the same value>@postgres:5432/kyberlift
```

`KYBERLIFT_DATABASE_URL` in the same file keeps applying to `make api` on the host; the
container uses `KYBERLIFT_CONTAINER_DATABASE_URL` (SQLite in the `kyberlift-data` volume when
empty).

Then `docker compose --profile postgres up -d`. The API applies migrations on start.

## C. Shared server

Kyberlift has no built-in TLS and no network rate limiting. On a shared server, run it as in
setup B and put a reverse proxy in front that terminates HTTPS. Then:

1. Set `KYBERLIFT_COOKIE_SECURE=true` so the session cookie is only sent over HTTPS.
2. Set `KYBERLIFT_ALLOWED_HOSTS` to the host name users type (for example
   `kyberlift.internal.example`). Requests for other names are refused, which also blocks
   DNS-rebinding attacks.
3. Keep the container port bound to 127.0.0.1 and let only the proxy reach it.
4. Rate-limit `POST /api/v1/auth/login` at the proxy (for example 10 requests per minute per
   address). Kyberlift's own throttle is per process and resets on restart.
5. Allow request bodies up to 5 MB (the GitHub webhook limit); Kyberlift rejects larger ones.
6. Leave `KYBERLIFT_CORS_ORIGINS` empty: the dashboard is served from the same origin.
7. Give users viewer access first, operator only where they will scan and approve patches.

For the GitHub App inside the container, mount the private key file read-only (for example
`./secrets/github-app.pem:/run/secrets/github-app.pem:ro` in a `docker-compose.override.yml`) and
set `KYBERLIFT_GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem`. Keep the file out of the
repository.

If GitHub should send webhooks, the webhook URL must be reachable from GitHub and its host name
must be in `KYBERLIFT_ALLOWED_HOSTS`. Webhooks are optional: pull requests are created without
them, and only review status updates depend on them.

Scans and verification run in a background worker inside the API process, so requests answer
quickly and no long proxy timeout is needed. The worker is one thread: jobs run one at a time, in
the order they were queued. Restarting the API fails any job that was running (it is reported as
`interrupted` and can simply be started again); queued jobs are kept and run after the restart.
Set `KYBERLIFT_RUN_WORKER=false` only on an extra API process that should serve requests without
running jobs.

## Configuration

All settings are environment variables; `.env.example` lists every one with its default.

| Variable | Purpose |
|---|---|
| `KYBERLIFT_DATABASE_URL` | SQLite (default) or PostgreSQL URL |
| `KYBERLIFT_WORKSPACES` | approved folders; repositories must resolve inside them |
| `KYBERLIFT_API_TOKEN` | optional bearer token for automation (acts as admin) |
| `KYBERLIFT_ALLOWED_HOSTS` | host names the API answers to |
| `KYBERLIFT_COOKIE_SECURE` | `true` when served over HTTPS |
| `KYBERLIFT_CORS_ORIGINS` | only for a dashboard served from a different origin |
| `KYBERLIFT_GITHUB_*` | optional GitHub App (see `docs/security/github-app.md`) |
| `KYBERLIFT_AI_*` | optional AI explanations (see `docs/security/ai-assistant.md`) |
| `KYBERLIFT_RUN_WORKER` | `false` to serve requests without running background jobs (default `true`) |
| `KYBERLIFT_GO_ANALYZER` | prebuilt analyzer binary (the image sets this) |

Secrets (`KYBERLIFT_API_TOKEN`, the GitHub private key file, AI API keys, `POSTGRES_PASSWORD`)
belong in `.env` or your secret store, never in the repository or the image. `.env` is excluded
from both by `.gitignore` and `.dockerignore`.

## Backups and upgrades

- **SQLite:** stop the API, then copy the database file (`/data/kyberlift.db` in the volume:
  `docker compose run --rm -v "$PWD:/backup" api cp /data/kyberlift.db /backup/`).
- **PostgreSQL:** `pg_dump` as usual.
- **Upgrades:** back up, replace the code or image, start the API. Migrations run on start
  (`kyberlift db upgrade` also runs them by hand) and are forward-only in production; downgrade
  scripts exist but drop the data of the tables they remove.

The database holds findings, plans, patches and evidence, which include excerpts of your source
code. Protect backups like the source itself.

## What was tested

- Setup A: on Linux (development) and on macOS by the project owner, including accounts.
- Setup B: the image could not be built in the development environment because no container
  registry was reachable. Instead, each build stage's commands were run from a clean copy of the
  build context, and the result was run as uid 10001 with the image's environment, a read-only
  source tree and a read-only repository: first start refused without an admin, the healthcheck
  command passed, and a scan, migration preview and verification (PASSED) worked through the API,
  with no files written outside `/data`, `/tmp` and the home directory. `docker compose config`
  validated the compose file. The Compose security options were then checked with a real
  container (a static probe image built `FROM scratch`): it ran as uid 10001, could not write to
  the root filesystem, and could execute files in `/tmp` and the home directory. Without the
  explicit `exec` option Docker's default `noexec` blocked that, which would have broken
  verification; the probe caught this before release.
- Real image: built by the project owner on macOS (Apple silicon, Colima, Docker 29.9.3, classic
  builder) in 83 s; admin created with `docker compose run`, container reported healthy, health
  endpoint answered with accounts authentication. Inside that container, through the API:
  sign-in, registering `/workspaces/classical-tls`, a scan (2 findings), a migration preview and
  a verification that PASSED, so the Go toolchain and the executable in-memory folders work
  under the hardened Compose settings.
- The CI workflow builds the real image, checks it refuses to start without an admin, waits for
  the healthcheck, and runs a scan, preview and verification through the API. It has not been
  run yet: it runs when the repository is pushed to GitHub.
- PostgreSQL 16: migrations up and down, and the full API flow with accounts
  (`tests/integration/test_postgres.py`, run with `KYBERLIFT_TEST_POSTGRES_URL`).
- Setup C: not tested. The settings it relies on are covered by unit and integration tests.

## Published image

Each release publishes `ghcr.io/narendarreddyk7-beep/kyberlift` for `linux/amd64` and
`linux/arm64`, tagged with the version (`0.3.0`, `0.3`) and `latest`. The release workflow
(`.github/workflows/release.yml`) first builds the image and runs the same check as CI against it
(refuses to start without an admin; scans the three-language example; previews and verifies the TLS
recipe), and only then publishes it with an SBOM and a build provenance attestation:

```bash
gh attestation verify oci://ghcr.io/narendarreddyk7-beep/kyberlift:latest --owner narendarreddyk7-beep
```

The image contains the bundled examples under `/app/examples`. Mount your own code read-only under
`/workspaces` and list every approved root in `KYBERLIFT_WORKSPACES`, separated by `:`. The README's
quick start uses the same hardening as `docker-compose.yml`: read-only root, executable `tmpfs`
for verification, no capabilities, `no-new-privileges`, and a loopback-only port. The image does not
include the verification sandbox's container runtime; code other than the bundled examples is
reported as blocked unless you run a separate sandbox worker (`docs/security/sandbox.md`).
