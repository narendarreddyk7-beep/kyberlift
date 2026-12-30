# GitHub Action

Kyberlift runs in GitHub Actions on every push and pull request. On a pull request it compares the
change with its base commit and fails the check only when the change **adds** quantum-vulnerable
or unresolved cryptography, so a repository that already uses RSA can adopt it without a wall of
failures. It never changes code and never needs secrets.

## Quick start

`.github/workflows/kyberlift.yml`:

```yaml
name: kyberlift
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write # only for the code scanning upload; remove it with upload-sarif: false

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: narendarreddyk7-beep/kyberlift@v0.6.0
```

Pin a release tag, or a full commit SHA for the strictest supply-chain policy. Linux runners only.

## What you see

- **Job summary**: on a pull request, the findings it introduces with links to the lines, and
  everything in the repository folded underneath; on a push, everything.
- **Annotations** on the changed lines: up to 10 errors (CRITICAL, HIGH) and 10 warnings (MEDIUM,
  UNKNOWN). These work in every repository, private ones included.
- **Code scanning** (Security tab, and alerts on the pull request): uploaded as SARIF with stable
  fingerprints, so an alert follows the code as lines move. Free for public repositories; private
  ones need GitHub Code Security. If the upload is not allowed, the step reports it and the check
  carries on.
- **The check fails** when the pull request introduces a finding at or above `fail-on`.

Informational findings (a file that imports a crypto library and nothing more) are counted but not
listed, annotated or uploaded.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory to scan, relative to the repository root. |
| `fail-on` | `unknown` | `critical`, `high`, `medium`, `unknown`, `low` or `never`. `unknown` fails on anything that needs a person to look, including a new RSA or elliptic-curve key whose use cannot be determined; `high` fails only on findings Kyberlift rates HIGH or CRITICAL. |
| `gate` | `new` | `new` judges only what a pull request introduces; on pushes and schedules nothing is compared, so the check only reports. `all` judges every finding, on every event. |
| `include-tests` | `false` | Also report findings in test files and test folders. |
| `upload-sarif` | `true` | Upload to code scanning. Needs `security-events: write`. |

## Outputs

| Output | Meaning |
| --- | --- |
| `findings` | Findings in the scanned directory. |
| `new-findings` | Findings the pull request introduces; empty when nothing was compared. |
| `failing-findings` | Findings at or above `fail-on` that the gate judged. |
| `compared-with-base` | `true` when a pull request's base commit was scanned and compared. |
| `sarif-file` | Path of the SARIF file, for your own upload or artifact step. |

## How "new" is decided

The Action scans the pull request's head and its base commit (fetched on its own, so
`fetch-depth: 1` is enough) and compares finding fingerprints. A fingerprint is built from the rule,
the file path, the resolved symbol and the statement's text, not its line number, so moving code
does not make a finding new; changing the statement, or moving it to another file, does.

## Examples

Report only, never fail:

```yaml
      - uses: narendarreddyk7-beep/kyberlift@v0.6.0
        with:
          fail-on: never
```

A monorepo service, failing only on HIGH findings:

```yaml
      - uses: narendarreddyk7-beep/kyberlift@v0.6.0
        with:
          path: services/payments
          fail-on: high
```

## The same thing without the Action

The Action is a thin wrapper around the CLI:

```sh
kyberlift scan . -f json --skip-test-code -o head.json --exit-zero
kyberlift scan . -f sarif --skip-test-code -o kyberlift.sarif --exit-zero
kyberlift scan . -f markdown --skip-test-code --baseline base.json --fail-on unknown
```

`--baseline` takes a previous `-f json` result and reports only findings that are not in it.

## Limits

The Action sees what the scanner sees: Go, Python and Java source, with the coverage and misses
described in [`benchmark.md`](benchmark.md) and [`real-world-trial.md`](real-world-trial.md). A
passing check does not mean a change contains no quantum-vulnerable cryptography.
