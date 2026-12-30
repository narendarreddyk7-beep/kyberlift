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
    "go-x509-parse-key": Classification(
        QV,
        RiskLevel.UNKNOWN,
        "The encoding fixes the algorithm (PKCS #1 is always RSA, SEC 1 always an elliptic curve), and both "
        "are quantum-vulnerable, but loading or saving a key does not show whether it is used for signatures, "
        "encryption or key agreement, so exposure cannot be rated.",
        "An RSA or elliptic-curve key is read from, or written to, its encoded form.",
        "Trace where this key comes from and what it is used for: key files and their storage are part of "
        "any migration plan.",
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
_STATIC["go-nacl-box-keygen"] = Classification(
    QV,
    RiskLevel.HIGH,
    "NaCl box keys are X25519 keys used for key agreement: messages recorded now can be decrypted "
    "later once the agreement is broken (harvest now, decrypt later).",
    "An X25519 key pair for NaCl box (X25519 + XSalsa20-Poly1305) is generated.",
    "NaCl box has no post-quantum variant. Replacing it means changing the message format: " + _KEX_NEXT,
)
_STATIC["go-nacl-box"] = Classification(
    QV,
    RiskLevel.HIGH,
    "NaCl box agrees its key with X25519, which Shor's algorithm would break; the symmetric part "
    "(XSalsa20-Poly1305) is not the weak point. Recorded messages are exposed to harvest-now-decrypt-later.",
    "NaCl box (X25519 + XSalsa20-Poly1305) is used to encrypt, decrypt or agree a key.",
    "NaCl box has no post-quantum variant. Replacing it means changing the message format: " + _KEX_NEXT,
)
_STATIC["go-ssh-publickey-auth"] = Classification(
    QV,
    RiskLevel.MEDIUM,
    "SSH public-key authentication signs with the user's key. Every key type golang.org/x/crypto/ssh "
    "supports (RSA, ECDSA, Ed25519) is classical; the scanner cannot see which one is loaded. Forgery "
    "needs a quantum computer at the time of the login, so earlier sessions are not exposed by this.",
    "SSH public-key authentication is configured.",
    "Inventory the SSH keys in use. No post-quantum SSH signature algorithm is standardised yet, so "
    "there is nothing to migrate to today; track OpenSSH and x/crypto/ssh. The session's key exchange "
    "is a separate, more urgent question.",
    MigrationStatus.NEEDS_CONTEXT,
)
_STATIC["go-nacl-sign"] = Classification(
    QV,
    RiskLevel.MEDIUM,
    "NaCl sign is Ed25519, a classical signature: forgery needs a quantum computer while the signature "
    "is still relied upon.",
    "NaCl sign (Ed25519) keys are generated or messages are signed or verified.",
    _SIG_NEXT,
)
_STATIC["go-ssh-hostkey-algorithms"] = Classification(
    QV,
    RiskLevel.MEDIUM,
    "SSH host key algorithms are the signatures the client accepts to authenticate the server; every one "
    "golang.org/x/crypto/ssh supports is classical. Forgery needs a quantum computer at the time of the "
    "connection, so recorded sessions are not exposed by this.",
    "An SSH client restricts which host key signature algorithms it accepts.",
    "No post-quantum SSH host key algorithm is standardised yet; track OpenSSH and x/crypto/ssh. The "
    "session's key exchange is a separate, more urgent question. No automated recipe; expert review required.",
    MigrationStatus.NEEDS_CONTEXT,
)
_STATIC["go-tls-cipher-suite"] = Classification(
    QV,
    RiskLevel.HIGH,
    "A TLS 1.2 cipher suite names a classical key exchange (ECDHE or RSA key transport). TLS 1.2 has no "
    "post-quantum key exchange at all, so any session negotiated with it is exposed to "
    "harvest-now-decrypt-later. RSA key transport suites additionally lack forward secrecy.",
    "A TLS 1.0-1.2 cipher suite constant is referenced. It matters only if it reaches a CipherSuites "
    "list and a peer negotiates TLS 1.2 or older; TLS 1.3 ignores that list.",
    "Check whether TLS 1.2 is still needed for your peers. Hybrid post-quantum key exchange "
    "(X25519MLKEM768) exists only in TLS 1.3, so the remedy is allowing and preferring TLS 1.3, not "
    "another TLS 1.2 suite. No automated recipe; expert review required.",
    MigrationStatus.NEEDS_CONTEXT,
)
_STATIC["go-tls-cipher-suite-table"] = Classification(
    QV,
    RiskLevel.LOW,
    "The table lists TLS 1.2 cipher suites, whose key exchange is classical, but a lookup table is what "
    "can be configured, not what is. The exposure is wherever a configuration picks suites from it, and "
    "Kyberlift reports that place separately when it can see it.",
    "A map lists TLS 1.0-1.2 cipher suites by name (or names by suite), so that a configuration can choose among them.",
    "Find where the configured suite names are read and what the default is. Prefer TLS 1.3, where hybrid "
    "post-quantum key exchange (X25519MLKEM768) exists; keep TLS 1.2 suites only for peers that need them.",
    MigrationStatus.NEEDS_CONTEXT,
)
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


# ---- Python (detection only; there are no Python recipes) ----

_PY_REVIEW = " Kyberlift has no migration recipe for Python; expert review required."
_STATIC["py-rsa-keygen"] = Classification(
    QV, RiskLevel.UNKNOWN,
    _STATIC["go-rsa-keygen"].risk_rationale, "An RSA key pair is generated.",
    "Trace where this key is used (signing, encryption, certificates) before choosing a migration path." + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-rsa-key-import"] = Classification(
    QV, RiskLevel.UNKNOWN,
    "RSA is quantum-vulnerable, but importing a key does not show whether it is used for signatures or "
    "encryption, so exposure cannot be rated.",
    "An RSA key is loaded.",
    "Trace where this key is used before choosing a migration path." + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-rsa-pkcs1v15"] = Classification(
    QV, RiskLevel.UNKNOWN,
    "RSA PKCS#1 v1.5 padding is used for both signatures and encryption; the padding object alone does "
    "not show which, so exposure cannot be rated.",
    "An RSA PKCS#1 v1.5 padding object is created.",
    "Find the sign, verify, encrypt or decrypt call this padding is passed to." + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-ec-keygen"] = Classification(
    QV, RiskLevel.UNKNOWN,
    "Elliptic-curve keys are quantum-vulnerable, but the same key type serves ECDSA signatures and ECDH "
    "key agreement; generation alone does not show which, so exposure cannot be rated.",
    "An elliptic-curve key is generated, derived or loaded.",
    "Trace whether this key signs (ECDSA) or agrees keys (ECDH) before choosing a migration path." + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-dsa-keygen"] = Classification(
    QV, RiskLevel.MEDIUM,
    "DSA rests on the discrete logarithm problem, which Shor's algorithm would solve; it is also "
    "deprecated in current standards.",
    "A DSA key or its parameters are generated.",
    f"Move off DSA; the standardised post-quantum signature schemes are {FIPS204_205}." + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
for _rule, _what in {
    "py-rsa-sign": "RSA signatures are created or verified.",
    "py-ecdsa-sign": "ECDSA signatures are created or verified, or an ECDSA key is handled.",
    "py-ed25519": "An Ed25519 or Ed448 signing key is created, loaded or used.",
    "py-jwt-sign": "A JSON Web Token is signed or verified with a public-key algorithm named in the call.",
}.items():
    _STATIC[_rule] = Classification(
        QV, RiskLevel.MEDIUM,
        "Classical signature: forgery needs a quantum computer while the signature is still relied upon.",
        _what, _SIG_NEXT.replace("No automated recipe is available yet; expert review required.", "").strip() + _PY_REVIEW,
    )  # fmt: skip
_STATIC["py-ssh-key"] = Classification(
    QV, RiskLevel.MEDIUM,
    "SSH keys sign to authenticate; every SSH key type in use today is classical. Forgery needs a quantum "
    "computer at the time of the login, so earlier sessions are not exposed by this.",
    "An SSH key is generated or loaded with paramiko.",
    "Inventory the SSH keys in use. No post-quantum SSH signature algorithm is standardised yet; the "
    "session's key exchange is a separate, more urgent question." + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
for _rule, _what in {
    "py-rsa-encrypt": "RSA public-key encryption or decryption is set up.",
    "py-ecdh-agree": "An elliptic-curve Diffie-Hellman key agreement is performed.",
    "py-dh": "Finite-field Diffie-Hellman parameters or keys are created.",
    "py-x25519": "An X25519 or X448 key-agreement key is generated or loaded.",
    "py-nacl-box": "NaCl box (X25519 + XSalsa20-Poly1305) is used.",
}.items():
    _STATIC[_rule] = Classification(
        QV, RiskLevel.HIGH,
        "Classical key establishment or public-key encryption: data recorded now can be decrypted once the "
        "scheme is broken (harvest now, decrypt later).",
        _what, _KEX_NEXT + _PY_REVIEW,
    )  # fmt: skip
_STATIC["py-x509-create"] = Classification(
    QV, RiskLevel.MEDIUM,
    "Certificates and requests are signed with the issuer's key, which is classical in every public CA today; "
    "the algorithm is set by the key passed to sign() and is not visible at the builder.",
    "An X.509 certificate or certificate request is being built.",
    "Plan certificate migration with your CA; post-quantum certificate signatures require ecosystem support."
    + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-tls-context"] = Classification(
    QuantumRelevance.NOT_DETERMINED, RiskLevel.UNKNOWN,
    "Python's ssl module uses the key exchange groups of the OpenSSL it is linked against. OpenSSL 3.5 and "
    "later offer the hybrid group X25519MLKEM768 by default; older versions offer classical groups only. "
    "The OpenSSL version is a property of the machine that runs the code, not of the source.",
    "A TLS context is created with OpenSSL's default key exchange groups.",
    "On each deployment target run: python -c \"import ssl; print(ssl.OPENSSL_VERSION)\". With 3.5 or later, "
    "confirm with a handshake test that a hybrid group is negotiated with your real peers. " + _PEER_NOTE,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-pyopenssl-context"] = Classification(
    QuantumRelevance.NOT_DETERMINED, RiskLevel.UNKNOWN,
    "pyOpenSSL uses the key exchange groups of the OpenSSL it is built against, usually the copy bundled "
    "with the cryptography package rather than the system's. OpenSSL 3.5 and later offer the hybrid group "
    "X25519MLKEM768 by default; older versions offer classical groups only.",
    "A TLS context is created with pyOpenSSL, using OpenSSL's default key exchange groups.",
    "On each deployment target run: python -c \"from OpenSSL import SSL; "
    "print(SSL.OpenSSL_version(SSL.OPENSSL_VERSION))\". With 3.5 or later, confirm with a handshake test "
    "that a hybrid group is negotiated with your real peers. " + _PEER_NOTE,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-key-load"] = Classification(
    QuantumRelevance.NOT_DETERMINED, RiskLevel.UNKNOWN,
    "The key's algorithm is decided by the key data, not by the call, so it cannot be determined statically. "
    "RSA, elliptic-curve and Ed25519 keys are all quantum-vulnerable.",
    "A key is loaded from PEM, DER or OpenSSH data.",
    "Find which key files or secrets reach this call and what algorithm they hold, then trace what the key "
    "is used for." + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-pq-library"] = Classification(
    QuantumRelevance.POST_QUANTUM, RiskLevel.INFORMATIONAL,
    "A post-quantum cryptography library is called.",
    "A post-quantum library is used. Kyberlift does not check which algorithm is selected, whether it is a "
    "standardised one, or whether the surrounding protocol uses it correctly.",
    "Confirm the algorithm is a standardised one (ML-KEM, ML-DSA, SLH-DSA) and review the protocol design.",
    MigrationStatus.NOT_APPLICABLE,
)  # fmt: skip
_STATIC["py-tls-ciphers"] = Classification(
    QV, RiskLevel.MEDIUM,
    "An OpenSSL cipher string selects TLS 1.2 and older cipher suites, whose key exchange is classical "
    "(ECDHE, DHE or RSA key transport); TLS 1.2 has no post-quantum key exchange. It does not affect TLS 1.3, "
    "where Python's ssl uses OpenSSL's groups, so the exposure depends on which versions the peers negotiate.",
    "A TLS context restricts the TLS 1.2 cipher suites with an OpenSSL cipher string.",
    "Check whether TLS 1.2 is still needed for your peers. Hybrid post-quantum key exchange exists only in "
    "TLS 1.3, so the remedy is allowing and preferring TLS 1.3 (minimum_version), not another cipher string."
    + _PY_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-ssh-publickey-auth"] = Classification(
    QV, RiskLevel.MEDIUM,
    _STATIC["py-ssh-key"].risk_rationale,
    "An SSH connection is made with public-key authentication (paramiko).",
    _STATIC["py-ssh-key"].recommended_next_step,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["py-import-only"] = _STATIC["go-import-only"]


# ---- Java (detection only; there are no Java recipes) ----

_JAVA_REVIEW = " Kyberlift has no migration recipe for Java; expert review required."
for _rule, _alg in {"java-rsa-key": "RSA", "java-ec-key": "elliptic-curve"}.items():
    _STATIC[_rule] = Classification(
        QV, RiskLevel.UNKNOWN,
        f"{_alg} keys are quantum-vulnerable, but creating or loading a key does not show whether it is used for "
        "signatures, encryption or key agreement, so exposure cannot be rated.",
        f"An {_alg} key pair is generated or a key is loaded.",
        "Trace where this key is used before choosing a migration path. Java 24 and later include ML-KEM and "
        "ML-DSA in the JDK." + _JAVA_REVIEW,
        MigrationStatus.NEEDS_CONTEXT,
    )  # fmt: skip
_STATIC["java-dsa-key"] = Classification(
    QV, RiskLevel.MEDIUM,
    "DSA rests on the discrete logarithm problem, which Shor's algorithm would solve; it is also deprecated "
    "in current standards.",
    "A DSA key pair is generated or a key is loaded.",
    f"Move off DSA; the standardised post-quantum signature schemes are {FIPS204_205}." + _JAVA_REVIEW,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
for _rule, _what in {
    "java-rsa-sign": "RSA signatures are created or verified.",
    "java-ecdsa-sign": "ECDSA signatures are created or verified.",
    "java-dsa-sign": "DSA signatures are created or verified.",
    "java-eddsa": "An EdDSA (Ed25519 or Ed448) key or signature is used.",
    "java-jwt-sign": "A JSON Web Token library is given a public-key signature algorithm.",
}.items():
    _STATIC[_rule] = Classification(
        QV, RiskLevel.MEDIUM,
        "Classical signature: forgery needs a quantum computer while the signature is still relied upon.",
        _what,
        _SIG_NEXT.replace("No automated recipe is available yet; expert review required.", "").strip() + _JAVA_REVIEW,
    )  # fmt: skip
for _rule, _what in {
    "java-rsa-encrypt": "RSA public-key encryption or decryption is set up.",
    "java-ecies": "ECIES public-key encryption is set up.",
    "java-key-agreement": "A classical key agreement (Diffie-Hellman family) is performed.",
    "java-dh": "Finite-field Diffie-Hellman keys or parameters are created or loaded.",
    "java-xdh": "An X25519 or X448 key-agreement key is generated or loaded.",
}.items():
    _STATIC[_rule] = Classification(
        QV, RiskLevel.HIGH,
        "Classical key establishment or public-key encryption: data recorded now can be decrypted once the "
        "scheme is broken (harvest now, decrypt later).",
        _what, _KEX_NEXT + _JAVA_REVIEW,
    )  # fmt: skip
_STATIC["java-pq"] = Classification(
    QuantumRelevance.POST_QUANTUM, RiskLevel.INFORMATIONAL,
    "A post-quantum algorithm is requested by name.",
    "A post-quantum algorithm is requested from the JCA. Kyberlift does not check that the provider supplies "
    "it or that the surrounding protocol uses it correctly.",
    "No migration needed for the algorithm choice; review the protocol design separately.",
    MigrationStatus.NOT_APPLICABLE,
)  # fmt: skip
_STATIC["java-jca-unresolved"] = Classification(
    QuantumRelevance.NOT_DETERMINED, RiskLevel.UNKNOWN,
    "This JCA factory always deals with public-key cryptography, but the algorithm name is not a literal or "
    "a constant of this file, so it could not be read from the source.",
    "A public-key JCA factory is called with an algorithm name the scanner could not resolve.",
    "Find where the algorithm name comes from (configuration, another class) and classify it by hand.",
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["java-tls-context"] = Classification(
    QuantumRelevance.NOT_DETERMINED, RiskLevel.UNKNOWN,
    "The key exchange groups of a Java TLS connection come from the JDK that runs the code. JDK 27 and later "
    "offer the hybrid group X25519MLKEM768 first by default (JEP 527); older JDKs offer classical groups only. "
    "The JDK version, and any jdk.tls.namedGroups setting, are properties of the deployment, not of this source. "
    "A context limited to TLS 1.2 cannot use a hybrid group at all.",
    "A TLS context is obtained with the JDK's default named groups.",
    "Check the JDK version of each deployment and whether jdk.tls.namedGroups is set. On JDK 27 or later, "
    "confirm with a handshake test that a hybrid group is negotiated with your real peers. " + _PEER_NOTE,
    MigrationStatus.NEEDS_CONTEXT,
)  # fmt: skip
_STATIC["java-import-only"] = _STATIC["go-import-only"]


def _classify_java_groups(attrs: dict[str, Any]) -> Classification:
    groups = ", ".join(attrs.get("named_groups", []))
    if attrs.get("hybrid_listed"):
        return Classification(
            QuantumRelevance.HYBRID_POST_QUANTUM, RiskLevel.INFORMATIONAL,
            f"The TLS named groups include a hybrid post-quantum group ({groups})"
            + ("; classical groups are listed too, so a peer without support still negotiates one. "
               if attrs.get("classical_listed") else ". ")
            + _PEER_NOTE,
            "TLS parameters explicitly list a hybrid post-quantum named group.",
            "Confirm with a handshake test against your real peers that it is negotiated.",
            MigrationStatus.NOT_APPLICABLE,
        )  # fmt: skip
    return Classification(
        QV, RiskLevel.HIGH,
        f"setNamedGroups pins the TLS key exchange to classical groups only ({groups}), so a hybrid post-quantum "
        "group is never offered even on a JDK that offers one by default. Recorded sessions are exposed to "
        "harvest-now-decrypt-later.",
        "TLS parameters restrict key exchange to classical named groups.",
        "Review why the list is pinned. On JDK 27 or later, add X25519MLKEM768 ahead of the classical groups or "
        "remove the call to use the JDK defaults. " + _PEER_NOTE + _JAVA_REVIEW,
    )  # fmt: skip


def _classify_py_curve(attrs: dict[str, Any]) -> Classification:
    curve = attrs.get("curve", "")
    if attrs.get("hybrid_listed"):
        return Classification(
            QuantumRelevance.HYBRID_POST_QUANTUM, RiskLevel.INFORMATIONAL,
            f"The TLS key exchange is set to {curve}, a hybrid post-quantum group. " + _PEER_NOTE,
            "A TLS context selects a hybrid post-quantum key exchange group.",
            "Confirm with a handshake test against your real peers that it is negotiated.",
            MigrationStatus.NOT_APPLICABLE,
        )  # fmt: skip
    return Classification(
        QV, RiskLevel.HIGH,
        f"set_ecdh_curve pins the TLS key exchange to one classical curve ({curve}), so a hybrid post-quantum "
        "group is never offered even where OpenSSL would offer one by default. Recorded sessions are exposed "
        "to harvest-now-decrypt-later.",
        "A TLS context restricts key exchange to a single classical elliptic curve.",
        "Review why the curve is pinned; removing the call restores OpenSSL's defaults, which include "
        "X25519MLKEM768 from OpenSSL 3.5. " + _PEER_NOTE + _PY_REVIEW,
    )  # fmt: skip


def _classify_ssh_kex(attrs: dict[str, Any]) -> Classification:
    peer = "The algorithm actually negotiated also depends on the remote peer."
    if attrs.get("key_exchanges_unresolved"):
        return Classification(
            QuantumRelevance.NOT_DETERMINED,
            RiskLevel.UNKNOWN,
            "The SSH key exchange list is set from an expression the scanner does not evaluate.",
            "An SSH configuration sets KeyExchanges, but the algorithms could not be read from the source.",
            "Find where the list is built and check whether it contains a hybrid post-quantum algorithm "
            "(mlkem768x25519-sha256). " + peer,
            MigrationStatus.NEEDS_CONTEXT,
        )
    names = ", ".join(attrs.get("key_exchanges", []))
    if attrs.get("hybrid_listed"):
        return Classification(
            QuantumRelevance.HYBRID_POST_QUANTUM,
            RiskLevel.INFORMATIONAL,
            f"The SSH key exchange list includes a hybrid post-quantum algorithm ({names})"
            + (
                "; classical algorithms are listed too, so a peer without support still negotiates one. "
                if attrs.get("classical_listed")
                else ". "
            )
            + peer,
            "An SSH configuration explicitly lists a hybrid post-quantum key exchange algorithm.",
            "Confirm against your real peers that the hybrid algorithm is the one negotiated.",
            MigrationStatus.NOT_APPLICABLE,
        )
    return Classification(
        QV,
        RiskLevel.HIGH,
        f"KeyExchanges is set explicitly to classical algorithms only ({names}). An explicit list "
        "replaces the library defaults, so no hybrid post-quantum algorithm is offered and recorded "
        "sessions are exposed to harvest-now-decrypt-later.",
        "An SSH configuration restricts key exchange to classical algorithms.",
        "Review why the list is pinned. If your golang.org/x/crypto version and your peers support it, "
        "add mlkem768x25519-sha256 ahead of the classical algorithms and test against real peers. "
        "No automated recipe; expert review required. " + peer,
    )


def classify(rule_id: str, attrs: dict[str, Any], ctx: ModuleContext) -> Classification:
    if rule_id == "java-tls-named-groups":
        return _classify_java_groups(attrs)
    if rule_id == "py-tls-ecdh-curve":
        return _classify_py_curve(attrs)
    if rule_id == "go-ssh-kex":
        return _classify_ssh_kex(attrs)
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
