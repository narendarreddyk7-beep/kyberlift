# Contributing to Kyberlift

Thank you for helping. Kyberlift is a security tool, so the bar is correctness and honesty first:
a change that makes a number look better without making the tool better will not be merged.

## The fastest useful contribution: a detection report

If Kyberlift missed cryptography in your code, or reported something that is not there, open a
**Detection report** issue with the smallest snippet that shows it. Every confirmed report becomes
a labelled case in the benchmark (`tests/benchmark/`), so the published precision and recall stay
honest. Do not paste private code or secrets; a reduced example is enough.

## Set up

```bash
make setup        # Python environment, Kyberlift in editable mode
make test         # Go and Python tests
make web-test     # dashboard type-check and tests
make lint         # ruff, mypy, go vet and the label check
make benchmark    # precision and recall; fails if docs/benchmark.md is stale
make demo         # the whole pipeline on a bundled example
```

You need Python 3.12+, Go 1.24+ and Node.js 22+. Docker is only needed for the sandbox tests.

## Rules every change follows

These come from the project's design and are checked in review:

- **No invented cryptography and no algorithm chosen by AI.** Recipes only use standardised
  algorithms that the language's own library provides.
- **No fake results.** Tests, benchmark numbers and verification reports come from real runs.
- **No unsafe automatic changes.** Kyberlift prepares patches; a person approves them. Nothing is
  merged automatically.
- **No untrusted code execution outside the sandbox.**
- **No certification claims.** Never describe Kyberlift as NIST-certified, FIPS-validated,
  quantum-proof or compliance-certified.
- **No secrets in the repository, logs or frontend.** `python3 scripts/scan_secrets.py` must pass.

## Changing detection

1. Add or change a rule in `go/analyzer/` (Go), `packages/kyberlift/scanner/python_analyzer.py` or
   `java_analyzer.py`, and give every new rule id a risk policy in
   `packages/kyberlift/scanner/policy.py` (a test fails otherwise).
2. Add cases to the development sets with `// want: rule-id` or `# want: rule-id` comments. Never
   tune a rule against the `*held-out` sets: they are scored once and then replaced. See
   `docs/benchmark.md`.
3. Run `python scripts/benchmark.py --write` and commit the regenerated report.

## Pull requests

Keep each one to a single change, describe what you tested, and update `CHANGELOG.md` under
"Unreleased". CI must pass.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
