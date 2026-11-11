# Risk model

Kyberlift's risk levels are deterministic. The same finding and the same context always give the
same level, and every assessment lists its facts, assumptions and missing context separately.
Implementation: `packages/kyberlift/risk_engine/engine.py`. Tests: `tests/unit/test_risk_engine.py`.

## Inputs

| Input | Source | Values |
|---|---|---|
| Algorithm, purpose, quantum relevance, detection kind | scanner | see finding schema |
| `data_sensitivity` | user | `public`, `internal`, `confidential`, `long_lived_secret`, `unknown` |
| `exposure` | user | `local`, `internal`, `internet`, `unknown` |
| `long_lived_signatures` | user | `true`, `false`, not stated |

Context is given per repository with `kyberlift report --context file.json` or the flags
`--data-sensitivity`, `--exposure`, `--long-lived-signatures / --short-lived-signatures`.
Kyberlift never infers these values.

## Categories

| Category | Findings | Threat |
|---|---|---|
| CONFIDENTIALITY | classical key establishment, public-key encryption, TLS key exchange that stays classical | harvest now, decrypt later |
| AUTHENTICITY | classical signatures, signing key generation, certificate signature algorithms | forgery while the signature is still trusted |
| UNDETERMINED | RSA key generation, bare curve selection, certificate creation, unresolved TLS groups, TLS defaults without a go.mod | cannot be rated |
| POST_QUANTUM | ML-KEM, ML-DSA, hybrid TLS groups (explicit or default) | none indicated |
| UNCONFIRMED | import without a detected operation | not assessed |

## Levels

**Confidentiality.** Sensitivity score s: public 0, internal 1, confidential 2, long-lived secret 3.
Exposure score e: local 0, internal 1, internet 2.

| Condition | Level |
|---|---|
| sensitivity unknown | HIGH (baseline), status NEEDS_CONTEXT |
| public data | LOW |
| s + e = 5 | CRITICAL |
| s + e = 3 or 4 | HIGH |
| s + e = 2 | MEDIUM |
| s + e = 1 | LOW |

If sensitivity is known and exposure is not, exposure is assessed as `internet` and that is
recorded as an assumption.

**Authenticity.** HIGH when signatures are declared long-lived; otherwise LOW for `internal` or
`local` exposure and MEDIUM for `internet` or unknown exposure. Never CRITICAL.

**Undetermined** is always UNKNOWN. **Post-quantum** and **unconfirmed** keep the scanner level
(INFORMATIONAL, or LOW for TLS defaults that offer a hybrid group).

Findings in `_test.go` files are capped at LOW.

## Limits

One context applies to the whole repository; per-service or per-path context is not supported.
The model does not estimate when a cryptographically relevant quantum computer will exist, and
its levels are a prioritisation aid, not a compliance statement.
