"""Baseline classification policy for raw analyzer findings.

Deterministic and table-driven. It records *why* a level was chosen in
``risk_rationale``. Data sensitivity, exposure and peer capabilities are not
known at scan time, so these are baseline levels that the risk engine
(Phase 3) refines with user-supplied context.

Baseline rules:
* HIGH   - classical key establishment / public-key encryption: recorded
           ciphertext can be decrypted later ("harvest now, decrypt later").
* MEDIUM - classical signatures: forgery needs a quantum computer at the time
           of the attack; exposure depends on how long signatures are trusted.
* LOW    - configuration that already offers hybrid post-quantum key exchange
           by default but depends on the peer.
* INFORMATIONAL - post-quantum usage, or unconfirmed import-only notes.
* UNKNOWN - purpose or effective configuration cannot be determined statically.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kyberlift.schema import MigrationStatus, QuantumRelevance, RiskLevel

QV = QuantumRelevance.QUANTUM_VULNERABLE
FIPS203 = "NIST FIPS 203 (ML-KEM)"
FIPS204_205 = "NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)"


@dataclass(frozen=True)
class Classification:
    quantum_relevance: QuantumRelevance
    risk_level: RiskLevel
    risk_rationale: str
    explanation: str
    recommended_next_step: str
    migration_status: MigrationStatus = MigrationStatus.DISCOVERED


_SIG_NEXT = (
    "Inventory who verifies these signatures and how long they must remain trustworthy, then plan a "
    f"migration to a standardised signature scheme ({FIPS204_205}). ML-KEM is not a replacement for "
    "signatures. No automated recipe is available yet; expert review required."
)
_KEX_NEXT = (
    "Identify the protocol and the peer. Prefer a protocol-level hybrid key exchange (for TLS: "
    f"X25519MLKEM768) or a KEM-based design using {FIPS203}; a signature scheme is not a replacement. "
    "Custom key-agreement protocols need expert review."
)

_STATIC: dict[str, Classification] = {
    "go-rsa-keygen": Classification(
        QV,
        RiskLevel.UNKNOWN,
        "RSA is quantum-vulnerable, but key generation alone does not show whether the key is used "
        "for signatures or encryption, so exposure cannot be rated.",
        "An RSA key pair is generated. RSA relies on integer factorisation, which Shor's algorithm "
        "would break on a cryptographically relevant quantum computer.",
        "Trace where this key is used (signing, encryption, certificates) before choosing a migration path.",
        MigrationStatus.NEEDS_CONTEXT,
    ),
    "go-rsa-encrypt": Classification(
        QV,
        RiskLevel.HIGH,
        "Classical public-key encryption: ciphertext recorded today could be decrypted once a "
        "quantum computer exists. Data sensitivity and lifetime are unknown.",
        "RSA public-key encryption/decryption is performed. Confidentiality depends on RSA.",
        "Determine what is encrypted and for how long it must stay confidential. The usual replacement "
        f"is a KEM plus symmetric encryption ({FIPS203}), which changes the protocol and needs expert "
        "review; it is not a drop-in API swap.",
    ),
    "go-rsa-sign": Classification(
        QV,
        RiskLevel.MEDIUM,
        "Classical signature: not exposed to harvest-now-decrypt-later; forgery requires a quantum "
        "computer while the signature is still relied upon.",
        "RSA signatures are created or verified.",
        _SIG_NEXT,
    ),
    "go-ecdsa-keygen": Classification(
        QV,
        RiskLevel.MEDIUM,
        "ECDSA keys are used for signatures; see signature rationale.",
        "An ECDSA signing key pair is generated. ECDSA relies on the elliptic-curve discrete "
        "logarithm problem, which Shor's algorithm would break.",
        _SIG_NEXT,
    ),
    "go-ecdsa-sign": Classification(
        QV,
        RiskLevel.MEDIUM,
        "Classical signature: forgery requires a quantum computer while the signature is still relied upon.",
        "ECDSA signatures are created or verified.",
        _SIG_NEXT,
    ),
    "go-ed25519-keygen": Classification(
        QV,
        RiskLevel.MEDIUM,
        "Ed25519 keys are used for signatures; see signature rationale.",
        "An Ed25519 signing key pair is generated (elliptic-curve based, quantum-vulnerable).",
        _SIG_NEXT,
    ),
    "go-ed25519-sign": Classification(
        QV,
        RiskLevel.MEDIUM,
        "Classical signature: forgery requires a quantum computer while the signature is still relied upon.",
        "Ed25519 signatures are created or verified.",
        _SIG_NEXT,
    ),
    "go-ecdh-curve": Classification(
        QV,
        RiskLevel.HIGH,
        "Classical key establishment: a recorded exchange lets a future quantum attacker recover the "
        "shared secret. Protocol and data lifetime are unknown.",
        "An ECDH curve is selected for key agreement.",
        _KEX_NEXT,
    ),
    "go-ecdh-agree": Classification(
        QV,
        RiskLevel.HIGH,
        "Classical key establishment (matched heuristically by method name): recorded exchanges are "
        "exposed to harvest-now-decrypt-later.",
        "An ECDH shared secret appears to be computed.",
        _KEX_NEXT,
    ),
    "go-x25519": Classification(
        QV,
        RiskLevel.HIGH,
        "Classical key establishment: recorded exchanges are exposed to harvest-now-decrypt-later.",
        "X25519 Diffie-Hellman is performed.",
        _KEX_NEXT,
    ),
    "go-elliptic-curve": Classification(
        QV,
        RiskLevel.UNKNOWN,
        "An elliptic curve is selected, but the curve alone does not show whether it is used for "
        "signatures or key agreement.",
        "A NIST elliptic curve is selected. Elliptic-curve public-key schemes are quantum-vulnerable.",
        "Check the surrounding call (reported separately when recognised) to determine the purpose.",
        MigrationStatus.NEEDS_CONTEXT,
    ),
    "go-x509-create": Classification(
        QuantumRelevance.NOT_DETERMINED,
        RiskLevel.UNKNOWN,
        "The certificate signature algorithm depends on the signing key and template, which are not "
        "resolved statically.",
        "An X.509 certificate or certificate request is created.",
        "Identify the signing key type and the relying parties. Certificate migration depends on CA and "
        "ecosystem support for post-quantum signatures; changing TLS key exchange does not migrate "
        "certificate signatures.",
        MigrationStatus.NEEDS_CONTEXT,
    ),
    "go-x509-sigalg": Classification(
        QV,
        RiskLevel.MEDIUM,
        "Classical certificate signature algorithm selected explicitly.",
        "A classical X.509 signature algorithm constant is referenced.",
        "Plan certificate migration with your CA; post-quantum certificate signatures require "
        "ecosystem support. Expert review required.",
    ),
    "go-mlkem": Classification(
        QuantumRelevance.POST_QUANTUM,
        RiskLevel.INFORMATIONAL,
        "Standardised post-quantum KEM in use.",
        "ML-KEM (FIPS 203) from the Go standard library is used. Kyberlift does not assess whether "
        "the surrounding protocol uses it correctly.",
        "No migration needed for the algorithm choice; review the protocol design separately.",
        MigrationStatus.NOT_APPLICABLE,
    ),
    "go-import-only": Classification(
        QuantumRelevance.NOT_DETERMINED,
        RiskLevel.INFORMATIONAL,
        "Import without a detected operation is not confirmed cryptographic usage.",
        "A cryptography package is imported, but no supported operation was detected in this file.",
        "Review manually if this package matters; usage may happen through types, interfaces or "
        "patterns the scanner does not cover.",
        MigrationStatus.NOT_APPLICABLE,
    ),
}
_STATIC["go-dsa-keygen"] = Classification(
    QV,
    RiskLevel.MEDIUM,
    "DSA rests on the discrete logarithm problem, which Shor's algorithm would solve. It is also "
    "frozen and deprecated in Go, so it should be replaced whether or not quantum computers arrive.",
    "A DSA key or its parameters are generated.",
    "Move off DSA. For signatures the standardised post-quantum replacement is ML-DSA "
    f"({FIPS204_205}); Ed25519 is a classical interim improvement. Expert review required.",
    MigrationStatus.NEEDS_CONTEXT,
)
_STATIC["go-dsa-sign"] = Classification(
    QV,
    RiskLevel.MEDIUM,
    "Classical signature on the discrete logarithm problem: forgery needs a quantum computer while "
    "the signature is still relied upon. DSA is additionally deprecated and frozen in Go.",
    "DSA signatures are created or verified.",
    "Move off DSA. For signatures the standardised post-quantum replacement is ML-DSA "
    f"({FIPS204_205}); Ed25519 is a classical interim improvement. Expert review required.",
)
_STATIC["go-mlkem-method"] = _STATIC["go-mlkem"]
_STATIC["go-circl-mlkem"] = Classification(
    QuantumRelevance.POST_QUANTUM,
    RiskLevel.INFORMATIONAL,
    "Standardised post-quantum KEM in use.",
    "ML-KEM (FIPS 203) from Cloudflare CIRCL is used.",
    "No migration needed for the algorithm choice; review the protocol design separately.",
    MigrationStatus.NOT_APPLICABLE,
)
_STATIC["go-circl-mldsa"] = Classification(
    QuantumRelevance.POST_QUANTUM,
    RiskLevel.INFORMATIONAL,
    "Standardised post-quantum signature in use.",
    "ML-DSA (FIPS 204) from Cloudflare CIRCL is used.",
    "No migration needed for the algorithm choice.",
    MigrationStatus.NOT_APPLICABLE,
)

_PEER_NOTE = "The group actually negotiated always depends on the remote peer."


def parse_go_version(text: str) -> tuple[int, int] | None:
    parts = text.strip().removeprefix("go").split(".")
    try:
        return int(parts[0]), int(parts[1]) if len(parts) > 1 else 0
    except (ValueError, IndexError):
        return None


@dataclass(frozen=True)
class ModuleContext:
    """Facts about the Go module that contains a finding (None = not found)."""

    go_version: str | None
    mlkem_disabled_by: str | None  # e.g. "go.mod godebug tlsmlkem=0"


def _classify_tls_defaults(attrs: dict[str, Any], ctx: ModuleContext) -> Classification:
    what = "A crypto/tls configuration relies on Go's default key exchange groups."
    if attrs.get("via") == "net/http":
        what = (
            f"{attrs.get('entry_point', 'A net/http entry point')} serves TLS without a tls.Config, "
            "so Go's default key exchange groups apply."
        )
    if attrs.get("max_version_below_tls13"):
        return Classification(
            QV,
            RiskLevel.HIGH,
            f"MaxVersion is {attrs.get('max_version')}; hybrid post-quantum groups are only negotiated "
            "in TLS 1.3, so key exchange stays classical.",
            what,
            "Allow TLS 1.3 after checking peer compatibility. Expert review required; no automated recipe.",
        )
    assigned = attrs.get("curve_preferences_assigned_lines")
    if assigned:
        where = ", ".join(str(n) for n in assigned)
        return Classification(
            QuantumRelevance.CONTEXT_DEPENDENT,
            RiskLevel.UNKNOWN,
            f"CurvePreferences of this configuration is assigned at line {where} on some code paths (reported "
            "separately), so the effective groups depend on the path taken.",
            what,
            "Review this configuration together with the assignment and decide which groups each path needs.",
            MigrationStatus.NEEDS_CONTEXT,
        )
    if attrs.get("max_version_unresolved"):
        return Classification(
            QuantumRelevance.CONTEXT_DEPENDENT,
            RiskLevel.UNKNOWN,
            "MaxVersion is set from an expression the scanner does not evaluate; hybrid groups need TLS 1.3.",
            what,
            "Check which maximum TLS version this configuration ends up with.",
            MigrationStatus.NEEDS_CONTEXT,
        )
    if ctx.mlkem_disabled_by:
        return Classification(
            QV,
            RiskLevel.HIGH,
            f"The default hybrid group is disabled by {ctx.mlkem_disabled_by}.",
            what,
            "Find out why the hybrid group was disabled (often a middlebox or peer incompatibility) "
            "before re-enabling it.",
            MigrationStatus.NEEDS_CONTEXT,
        )
    version = parse_go_version(ctx.go_version) if ctx.go_version else None
    if version is None:
        return Classification(
            QuantumRelevance.CONTEXT_DEPENDENT,
            RiskLevel.UNKNOWN,
            "No go.mod go version was found for this file, so the effective default groups are unknown.",
            what,
            "Determine the Go toolchain and go.mod go line used to build this code.",
            MigrationStatus.NEEDS_CONTEXT,
        )
    if version < (1, 24):
        return Classification(
            QV,
            RiskLevel.HIGH,
            f"go.mod declares go {ctx.go_version}. Go enables X25519MLKEM768 by default only from Go 1.24, "
            "and default GODEBUG behaviour follows the go.mod go line, so key exchange stays classical "
            "even when built with a newer toolchain.",
            what,
            "Plan a reviewed upgrade of the go.mod go line to 1.24 or newer (recipe "
            "'go-toolchain-pq-readiness'; see 'kyberlift plan'), then verify builds, tests and peer compatibility.",
        )
    return Classification(
        QuantumRelevance.HYBRID_POST_QUANTUM,
        RiskLevel.LOW,
        f"go.mod declares go {ctx.go_version}; from Go 1.24 the default group list includes the "
        f"X25519MLKEM768 hybrid. {_PEER_NOTE} Runtime GODEBUG environment overrides are not visible "
        "to static analysis.",
        what,
        "Confirm with a handshake test against your real peers that a hybrid group is negotiated. "
        "Certificate signatures remain classical and are a separate migration.",
        MigrationStatus.NOT_APPLICABLE,
    )


def classify(rule_id: str, attrs: dict[str, Any], ctx: ModuleContext) -> Classification:
    if rule_id == "go-tls-default-groups":
        return _classify_tls_defaults(attrs, ctx)
    if rule_id == "go-tls-explicit-classical-groups":
        groups = ", ".join(attrs.get("curve_preferences", []))
        return Classification(
            QV,
            RiskLevel.HIGH,
            f"CurvePreferences is set explicitly to classical groups only ({groups}). An explicit list "
            "replaces Go's defaults, so the hybrid post-quantum group is never offered and recorded "
            "sessions are exposed to harvest-now-decrypt-later.",
            "A crypto/tls configuration restricts key exchange to classical elliptic-curve groups.",
            "Review why the list is pinned. If peers allow it, add a hybrid group such as "
            "X25519MLKEM768 while keeping a classical fallback (recipe 'go-tls-pq-readiness'; see 'kyberlift plan') "
            "and verify with a handshake test. " + _PEER_NOTE,
        )
    if rule_id == "go-tls-explicit-pq-groups":
        fallback = attrs.get("classical_fallback_listed")
        return Classification(
            QuantumRelevance.HYBRID_POST_QUANTUM if attrs.get("hybrid_listed") else QuantumRelevance.POST_QUANTUM,
            RiskLevel.INFORMATIONAL,
            "A post-quantum key exchange group is explicitly enabled"
            + (
                " with a classical fallback, so peers without support still negotiate a classical group. "
                if fallback
                else ". "
            )
            + _PEER_NOTE,
            "A crypto/tls configuration explicitly lists a post-quantum (hybrid) key exchange group.",
            "Confirm negotiation against real peers. Certificate signatures remain classical and are a "
            "separate migration.",
            MigrationStatus.NOT_APPLICABLE,
        )
    if rule_id == "go-tls-unresolved-groups":
        return Classification(
            QuantumRelevance.NOT_DETERMINED,
            RiskLevel.UNKNOWN,
            "CurvePreferences is computed at runtime or uses values the scanner does not evaluate.",
            "A crypto/tls configuration sets key exchange groups from a non-literal expression.",
            "Inspect the expression manually to determine which groups are effective.",
            MigrationStatus.NEEDS_CONTEXT,
        )
    known = _STATIC.get(rule_id)
    if known is not None:
        return known
    return Classification(
        QuantumRelevance.NOT_DETERMINED,
        RiskLevel.UNKNOWN,
        f"No classification policy exists for rule {rule_id!r}.",
        "A cryptographic pattern was detected by a rule without a policy entry.",
        "Manual review required.",
        MigrationStatus.NEEDS_CONTEXT,
    )
