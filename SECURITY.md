# Security policy

Kyberlift is pre-release software and has **not** had an external security review. Read
[`docs/security/security-review.md`](docs/security/security-review.md) for the known findings and
their status before relying on it.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository (private vulnerability reporting).
Do not open a public issue, and do not include real secrets or private code in the report.

Include what you did, what happened, and what you expected. You will get an acknowledgement, and
the fix will be released with credit unless you ask otherwise. This is a volunteer project, so
there are no guaranteed response times and no bug bounty.

## Supported versions

Only the latest release receives fixes.

## Scope

In scope: the API and dashboard, the analyzers, the patch and verification engines, the
verification sandbox, the GitHub App integration, and the published container image.

Especially interesting: anything that lets scanned code run outside the sandbox, reach the network
during verification, read host secrets, write to a scanned repository, or bypass an approval.
