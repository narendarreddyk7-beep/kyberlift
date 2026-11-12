"""Risk policy engine.

How a level is determined (also documented in docs/security/risk-model.md):

1. Findings whose purpose or effective configuration is not determined stay
   UNKNOWN. Context cannot make an unknown usage known.
2. Post-quantum, hybrid-by-default and import-only findings keep the scanner's
   INFORMATIONAL / LOW level.
3. Confidentiality findings (key establishment, public-key encryption, TLS key
   exchange that stays classical) are exposed to "harvest now, decrypt later".
   With sensitivity s (public 0 .. long-lived secret 3) and exposure e
   (local 0, internal 1, internet 2):
       public data -> LOW;  s+e >= 5 -> CRITICAL;  3..4 -> HIGH;  2 -> MEDIUM;  1 -> LOW
   Unknown exposure is assessed as internet (stated as an assumption).
   Unknown sensitivity keeps the HIGH baseline and is listed as missing context.
4. Authenticity findings (signatures, certificate signature algorithms) are not
   exposed to harvest-now-decrypt-later. LOW when not internet-exposed, MEDIUM
   otherwise or when exposure is unknown, HIGH when signatures are declared
   long-lived. Never CRITICAL.
5. Findings located in ``_test.go`` files are capped at LOW.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel

from kyberlift.risk_engine.context import DataSensitivity, Exposure, RiskContext
from kyberlift.schema import (
    CryptographicPurpose,
    DetectionKind,
    Finding,
    MigrationStatus,
    QuantumRelevance,
    RiskLevel,
)

P = CryptographicPurpose


class Category(StrEnum):
    CONFIDENTIALITY = "CONFIDENTIALITY"
    AUTHENTICITY = "AUTHENTICITY"
    POST_QUANTUM = "POST_QUANTUM"
    UNCONFIRMED = "UNCONFIRMED"
    UNDETERMINED = "UNDETERMINED"


class Automation(BaseModel):
    supported: bool
    recipe_id: str | None = None
    note: str


class Assessment(BaseModel):
    finding_id: str
    category: Category
    risk_level: RiskLevel
    baseline_risk_level: RiskLevel
    migration_status: MigrationStatus
    facts: list[str]  # observed by the scanner or stated by the user
    assumptions: list[str]  # inferred; may be wrong
    missing_context: list[str]
    # the six explanation points required for every finding
    what_was_found: str
    purpose: str
    why_quantum_matters: str
    context_needed: str
    relevant_standards: list[str]
    migration_approach: str
    automation: Automation


_FIPS203 = "NIST FIPS 203 (ML-KEM), https://csrc.nist.gov/pubs/fips/203/final"
_FIPS204 = "NIST FIPS 204 (ML-DSA), https://csrc.nist.gov/pubs/fips/204/final"
_FIPS205 = "NIST FIPS 205 (SLH-DSA), https://csrc.nist.gov/pubs/fips/205/final"
_GO_TLS = "Go crypto/tls Config.CurvePreferences, https://pkg.go.dev/crypto/tls#Config"

_SENS = {DataSensitivity.PUBLIC: 0, DataSensitivity.INTERNAL: 1, DataSensitivity.CONFIDENTIAL: 2,
         DataSensitivity.LONG_LIVED_SECRET: 3}  # fmt: skip
_EXPO = {Exposure.LOCAL: 0, Exposure.INTERNAL: 1, Exposure.INTERNET: 2}
_SIG_RULES = {"go-ecdsa-keygen", "go-ed25519-keygen", "go-x509-sigalg"}
_PURPOSE_TEXT = {
    P.KEY_ESTABLISHMENT: "Two parties derive a shared secret that protects the confidentiality of a session.",
    P.KEY_ENCAPSULATION: "A shared secret is transported to the holder of a private key (KEM).",
    P.PUBLIC_KEY_ENCRYPTION: "Data or a key is encrypted to a public key; confidentiality depends on the algorithm.",
    P.DIGITAL_SIGNATURE: "Data is signed or a signature is verified; authenticity depends on the algorithm.",
    P.KEY_GENERATION: "A key pair is generated; how the key is used decides the exposure.",
    P.CERTIFICATE_USAGE: "X.509 certificates bind identities to public keys using a signature.",
    P.TLS_CONFIGURATION: "TLS key exchange groups decide how session keys are agreed.",
    P.UNKNOWN: "The purpose could not be determined from this location alone.",
}
_SHOR = (
    "Shor's algorithm on a cryptographically relevant quantum computer would break RSA and "
    "elliptic-curve schemes. No such computer is publicly known to exist today."
)
_HNDL = _SHOR + " Encrypted traffic or data recorded now could be decrypted once one exists."
_FORGE = (
    _SHOR + " Signatures cannot be attacked retroactively: a forgery needs the quantum computer while the "
    "signature is still trusted."
)


def categorize(f: Finding) -> Category:
    ev = f.source_evidence
    if ev.detection_kind is DetectionKind.IMPORT_ONLY:
        return Category.UNCONFIRMED
    if f.quantum_relevance in {QuantumRelevance.POST_QUANTUM, QuantumRelevance.HYBRID_POST_QUANTUM}:
        return Category.POST_QUANTUM
    if f.quantum_relevance is not QuantumRelevance.QUANTUM_VULNERABLE:
        return Category.UNDETERMINED
    purpose = f.cryptographic_purpose
    if purpose in {P.KEY_ESTABLISHMENT, P.PUBLIC_KEY_ENCRYPTION, P.TLS_CONFIGURATION}:
        return Category.CONFIDENTIALITY
    if purpose is P.DIGITAL_SIGNATURE or ev.rule_id in _SIG_RULES:
        return Category.AUTHENTICITY
    return Category.UNDETERMINED  # e.g. RSA key generation, bare curve selection


def _automation(f: Finding) -> Automation:
    rule, attrs = f.source_evidence.rule_id, f.source_evidence.attributes
    planned = (
        "A recipe can prepare a reviewable patch for this pattern when its preconditions hold "
        "(kyberlift plan, then kyberlift patch --dry-run). Nothing is applied automatically."
    )
    if rule == "go-tls-explicit-classical-groups":
        return Automation(supported=True, recipe_id="go-tls-pq-readiness", note=planned)
    if rule == "go-tls-default-groups" and f.quantum_relevance is QuantumRelevance.QUANTUM_VULNERABLE:
        if attrs.get("max_version_below_tls13"):
            return Automation(
                supported=False, note="Raising the TLS version cap changes peer compatibility; expert review required."
            )
        if "tlsmlkem=0" in f.risk_rationale:
            return Automation(
                supported=False, note="The hybrid group was disabled deliberately; find out why before changing it."
            )
        return Automation(supported=True, recipe_id="go-toolchain-pq-readiness", note=planned)
    if categorize(f) in {Category.POST_QUANTUM, Category.UNCONFIRMED}:
        return Automation(supported=False, note="No migration is indicated for this finding.")
    return Automation(supported=False, note="No automated recipe exists for this pattern; expert review required.")


def _standards(f: Finding, cat: Category) -> list[str]:
    if f.cryptographic_purpose is P.TLS_CONFIGURATION:
        return [_FIPS203, _GO_TLS]
    if cat is Category.CONFIDENTIALITY or f.cryptographic_purpose is P.KEY_ENCAPSULATION:
        return [_FIPS203]
    if cat is Category.AUTHENTICITY or f.cryptographic_purpose is P.CERTIFICATE_USAGE:
        return [_FIPS204, _FIPS205]
    if cat is Category.UNDETERMINED:
        return [_FIPS203, _FIPS204, _FIPS205]
    return [_FIPS204, _FIPS205] if "ML-DSA" in f.algorithm else [_FIPS203] if "ML-KEM" in f.algorithm else []


def assess(f: Finding, ctx: RiskContext | None = None) -> Assessment:
    ctx = ctx or RiskContext()
    ev = f.source_evidence
    cat = categorize(f)
    facts = [
        f"{ev.detection_kind.value}: {ev.symbol} at {f.file_path}:{f.start_line} (confidence {f.confidence.value})."
    ]
    assumptions = list(ev.assumptions)
    missing: list[str] = []
    level = f.risk_level
    status = f.migration_status

    if cat is Category.CONFIDENTIALITY:
        if ctx.data_sensitivity is DataSensitivity.UNKNOWN:
            missing.append("data sensitivity and how long the protected data must stay confidential")
            if ctx.exposure is Exposure.UNKNOWN:
                missing.append("network exposure (can an adversary record the traffic?)")
            status = MigrationStatus.NEEDS_CONTEXT
        else:
            facts.append(f"Data sensitivity stated by the user: {ctx.data_sensitivity.value}.")
            if ctx.exposure is Exposure.UNKNOWN:
                e = _EXPO[Exposure.INTERNET]
                assumptions.append("Exposure is unknown; assessed as internet-exposed.")
                missing.append("network exposure (can an adversary record the traffic?)")
            else:
                e = _EXPO[ctx.exposure]
                facts.append(f"Exposure stated by the user: {ctx.exposure.value}.")
            s = _SENS[ctx.data_sensitivity]
            score = s + e
            level = (
                RiskLevel.LOW if s == 0 or score <= 1
                else RiskLevel.MEDIUM if score == 2
                else RiskLevel.HIGH if score <= 4
                else RiskLevel.CRITICAL
            )  # fmt: skip
            status = MigrationStatus.CLASSIFIED
        why = _HNDL
    elif cat is Category.AUTHENTICITY:
        if ctx.long_lived_signatures:
            level = RiskLevel.HIGH
            facts.append("The user states that signatures are relied upon for many years.")
        elif ctx.exposure in {Exposure.INTERNAL, Exposure.LOCAL}:
            level = RiskLevel.LOW
            facts.append(f"Exposure stated by the user: {ctx.exposure.value}.")
        else:
            level = RiskLevel.MEDIUM
            if ctx.exposure is Exposure.INTERNET:
                facts.append("Exposure stated by the user: internet.")
        if ctx.long_lived_signatures is None:
            missing.append("how long signatures or certificates produced here are trusted")
        if ctx.exposure is Exposure.UNKNOWN and not ctx.long_lived_signatures:
            missing.append("who verifies these signatures (exposure)")
        status = MigrationStatus.NEEDS_CONTEXT if missing else MigrationStatus.CLASSIFIED
        why = _FORGE
    elif cat is Category.UNDETERMINED:
        level = RiskLevel.UNKNOWN
        status = MigrationStatus.NEEDS_CONTEXT
        missing.append("how this key, curve, certificate or configuration is actually used")
        why = _SHOR + " Whether this location is affected depends on usage that was not determined."
    elif cat is Category.POST_QUANTUM:
        why = "This usage already relies on, or offers, a NIST-standardised post-quantum algorithm."
        if f.cryptographic_purpose is P.TLS_CONFIGURATION:
            missing.append("whether real peers negotiate the hybrid group (verify with a handshake test)")
    else:
        why = "Not assessed: an import alone is not confirmed cryptographic usage."

    if ev.in_test_file and level in {RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM}:
        level = RiskLevel.LOW
        facts.append("The finding is in a _test.go file; capped at LOW.")

    return Assessment(
        finding_id=f.finding_id,
        category=cat,
        risk_level=level,
        baseline_risk_level=f.risk_level,
        migration_status=status,
        facts=facts,
        assumptions=assumptions,
        missing_context=missing,
        what_was_found=f"{f.explanation} Algorithm: {f.algorithm}.",
        purpose=_PURPOSE_TEXT[f.cryptographic_purpose],
        why_quantum_matters=why,
        context_needed="; ".join(missing) if missing else "No further context is required for this classification.",
        relevant_standards=_standards(f, cat),
        migration_approach=f.recommended_next_step,
        automation=_automation(f),
    )


def assess_all(findings: list[Finding], ctx: RiskContext | None = None) -> list[Assessment]:
    return [assess(f, ctx) for f in findings]
