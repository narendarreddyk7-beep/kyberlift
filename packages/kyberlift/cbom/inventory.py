"""Normalise scan findings into a cryptographic asset inventory.

The inventory states only what static analysis observed. Attributes that
cannot be determined (key size, curve, protocol version, ...) are listed in
``unresolved`` instead of being filled with guesses.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, Field

from kyberlift.schema import DetectionKind, Finding, QuantumRelevance, ScanResult


class AssetKind(StrEnum):
    ALGORITHM = "algorithm"
    PROTOCOL = "protocol"
    CERTIFICATE = "certificate"


class Occurrence(BaseModel):
    finding_id: str
    file_path: str
    line: int
    symbol: str
    detection_kind: str
    confidence: str


class CryptoAsset(BaseModel):
    ref: str
    kind: AssetKind
    name: str
    purpose: set[str] = Field(default_factory=set)
    quantum_relevance: set[str] = Field(default_factory=set)
    libraries: set[str] = Field(default_factory=set)
    occurrences: list[Occurrence] = Field(default_factory=list)
    unresolved: set[str] = Field(default_factory=set)
    # algorithm attributes (CycloneDX vocabulary; None = not determined)
    primitive: str | None = None
    algorithm_family: str | None = None
    parameter_set: str | None = None
    elliptic_curve: str | None = None
    padding: str | None = None
    crypto_functions: set[str] = Field(default_factory=set)
    nist_quantum_security_level: int | None = None
    # protocol attributes
    protocol_type: str | None = None
    protocol_context: dict[str, str] = Field(default_factory=dict)
    uses: list[str] = Field(default_factory=list)  # refs of assets this one depends on


class Inventory(BaseModel):
    assets: list[CryptoAsset]
    excluded_import_only: int
    source: ScanResult


# CycloneDX 1.7 ellipticCurvesEnum values (cryptography-defs.schema.json).
_CURVES = {"P-224": "nist/P-224", "P-256": "nist/P-256", "P-384": "nist/P-384", "P-521": "nist/P-521"}
_FUNCTIONS = {
    "sign": "sign",
    "verify": "verify",
    "encrypt": "encrypt",
    "decrypt": "decrypt",
    "key-generation": "keygen",
    "encapsulate": "encapsulate",
    "decapsulate": "decapsulate",
}
# NIST PQC security categories stated in FIPS 203 / FIPS 204.
_PQ_LEVEL = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}
_SIG_FAMILY = {"RSA-PKCS1v15": "RSASSA-PKCS1", "RSA-PSS": "RSASSA-PSS", "ECDSA": "ECDSA", "Ed25519": "EdDSA"}
# TLS named groups -> (name, primitive, family, curve, parameter set, NIST level)
_TLS_GROUPS: dict[str, tuple[str, str, str | None, str | None, str | None, int]] = {
    "X25519": ("X25519", "key-agree", "ECDH", "other/Curve25519", None, 0),
    "P-256": ("ECDH (P-256)", "key-agree", "ECDH", "nist/P-256", None, 0),
    "P-384": ("ECDH (P-384)", "key-agree", "ECDH", "nist/P-384", None, 0),
    "P-521": ("ECDH (P-521)", "key-agree", "ECDH", "nist/P-521", None, 0),
    # Hybrid groups combine a classical exchange with ML-KEM; modelled with the
    # CycloneDX "combiner" primitive and the level of the ML-KEM component.
    "X25519MLKEM768": ("X25519MLKEM768", "combiner", None, None, None, 3),
    "SecP256r1MLKEM768": ("SecP256r1MLKEM768", "combiner", None, None, None, 3),
    "SecP384r1MLKEM1024": ("SecP384r1MLKEM1024", "combiner", None, None, None, 5),
    "MLKEM1024": ("ML-KEM-1024", "kem", "ML-KEM", None, "1024", 5),
}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _curve_from_name(algorithm: str) -> str | None:
    m = re.search(r"\((P-\d+)\)", algorithm)
    return _CURVES.get(m.group(1)) if m else None


def _algorithm_template(f: Finding) -> CryptoAsset | None:
    """Map one finding to an algorithm asset (without occurrences)."""
    rule, alg = f.source_evidence.rule_id, f.algorithm
    a = CryptoAsset(ref="", kind=AssetKind.ALGORITHM, name=alg)
    if rule == "go-rsa-keygen":
        a.primitive = "unknown"
        a.unresolved |= {"key size", "whether the key is used for signatures or encryption"}
    elif rule == "go-rsa-encrypt":
        a.primitive = "pke"
        a.algorithm_family = "RSAES-OAEP" if alg == "RSA-OAEP" else "RSAES-PKCS1"
        a.padding = "oaep" if alg == "RSA-OAEP" else "pkcs1v15"
        a.unresolved.add("key size")
    elif rule in {
        "go-rsa-sign",
        "go-ecdsa-sign",
        "go-ecdsa-keygen",
        "go-ed25519-sign",
        "go-ed25519-keygen",
        "go-x509-sigalg",
    }:
        a.primitive = "signature"
        a.algorithm_family = _SIG_FAMILY.get(alg)
        if alg == "RSA-PKCS1v15":
            a.padding = "pkcs1v15"
        if alg.startswith("RSA"):
            a.unresolved.add("key size")
        if alg == "ECDSA":
            a.unresolved.add("curve")
        if alg == "Ed25519":
            a.elliptic_curve = "other/Ed25519"
    elif rule in {"go-ecdh-curve", "go-ecdh-agree", "go-x25519"}:
        a.primitive, a.algorithm_family = "key-agree", "ECDH"
        a.elliptic_curve = "other/Curve25519" if alg == "X25519" else _curve_from_name(alg)
        if a.elliptic_curve is None:
            a.unresolved.add("curve")
    elif rule == "go-elliptic-curve":
        a.primitive = "unknown"
        a.elliptic_curve = _curve_from_name(alg)
        a.unresolved.add("whether the curve is used for signatures or key agreement")
    elif rule in {"go-mlkem", "go-mlkem-method", "go-circl-mlkem"}:
        a.primitive, a.algorithm_family = "kem", "ML-KEM"
        m = re.fullmatch(r"ML-KEM-(\d+)", alg)
        if m:
            a.parameter_set = m.group(1)
        else:
            a.unresolved.add("parameter set")
    elif rule == "go-circl-mldsa":
        a.primitive, a.algorithm_family = "signature", "ML-DSA"
        a.parameter_set = alg.removeprefix("ML-DSA-")
    else:
        return None
    classical = f.quantum_relevance is QuantumRelevance.QUANTUM_VULNERABLE
    a.nist_quantum_security_level = 0 if classical else _PQ_LEVEL.get(alg)
    fn = _FUNCTIONS.get(f.source_evidence.operation or "")
    if fn:
        a.crypto_functions.add(fn)
    a.ref = "crypto/algorithm/" + _slug("-".join(filter(None, [a.name, a.primitive, a.padding])))
    return a


def _occurrence(f: Finding) -> Occurrence:
    ev = f.source_evidence
    return Occurrence(
        finding_id=f.finding_id,
        file_path=f.file_path,
        line=f.start_line,
        symbol=ev.symbol,
        detection_kind=ev.detection_kind.value,
        confidence=f.confidence.value,
    )


def _merge(assets: dict[str, CryptoAsset], a: CryptoAsset, f: Finding | None) -> CryptoAsset:
    cur = assets.setdefault(a.ref, a)
    if cur is not a:
        cur.crypto_functions |= a.crypto_functions
        cur.unresolved |= a.unresolved
    if f is not None:
        cur.purpose.add(f.cryptographic_purpose.value)
        cur.quantum_relevance.add(f.quantum_relevance.value)
        cur.libraries.add(f.library)
        cur.occurrences.append(_occurrence(f))
    return cur


def build_inventory(result: ScanResult) -> Inventory:
    assets: dict[str, CryptoAsset] = {}
    excluded = 0
    for f in result.findings:
        ev = f.source_evidence
        if ev.detection_kind is DetectionKind.IMPORT_ONLY:
            excluded += 1  # an import is not a confirmed cryptographic asset
            continue
        if ev.rule_id.startswith("go-tls-"):
            p = CryptoAsset(
                ref=f"crypto/protocol/tls/{f.finding_id}",
                kind=AssetKind.PROTOCOL,
                name="TLS key exchange configuration",
                protocol_type="tls",
            )
            p.unresolved |= {"negotiated protocol version", "cipher suites", "peer capabilities"}
            p.protocol_context["groupSelection"] = ev.rule_id.removeprefix("go-tls-")
            for key in ("min_version", "max_version", "module_go_version"):
                if ev.attributes.get(key):
                    p.protocol_context[key] = str(ev.attributes[key])
            groups = ev.attributes.get("curve_preferences") or []
            if ev.rule_id == "go-tls-unresolved-groups" or not groups:
                p.unresolved.add("effective key exchange groups")
            else:
                p.protocol_context["configuredGroups"] = ", ".join(groups)
                for g in groups:
                    name, prim, fam, curve, pset, level = _TLS_GROUPS[g]
                    ga = CryptoAsset(
                        ref="crypto/algorithm/" + _slug(f"tls-group-{g}"),
                        kind=AssetKind.ALGORITHM,
                        name=name,
                        primitive=prim,
                        algorithm_family=fam,
                        elliptic_curve=curve,
                        parameter_set=pset,
                        nist_quantum_security_level=level,
                    )
                    ga = _merge(assets, ga, None)
                    ga.purpose.add("KEY_ESTABLISHMENT")
                    ga.libraries.add(f.library)
                    ga.quantum_relevance.add(
                        "QUANTUM_VULNERABLE"
                        if level == 0
                        else "POST_QUANTUM"
                        if prim == "kem"
                        else "HYBRID_POST_QUANTUM"
                    )
                    ga.occurrences.append(_occurrence(f))
                    p.uses.append(ga.ref)
            _merge(assets, p, f)
        elif ev.rule_id == "go-x509-create":
            c = CryptoAsset(
                ref=f"crypto/certificate/{f.finding_id}",
                kind=AssetKind.CERTIFICATE,
                name="X.509 certificate or request created at runtime",
            )
            c.unresolved |= {"signature algorithm", "subject", "issuer", "validity period", "subject public key"}
            _merge(assets, c, f)
        else:
            tmpl = _algorithm_template(f)
            if tmpl is None:
                tmpl = CryptoAsset(
                    ref="crypto/algorithm/" + _slug(f.algorithm),
                    kind=AssetKind.ALGORITHM,
                    name=f.algorithm,
                    primitive="unknown",
                    unresolved={"all algorithm attributes"},
                )
            _merge(assets, tmpl, f)
    return Inventory(assets=sorted(assets.values(), key=lambda a: a.ref), excluded_import_only=excluded, source=result)
