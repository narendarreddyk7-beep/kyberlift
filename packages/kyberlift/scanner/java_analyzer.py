"""Detection-only analyzer for Java source.

Java's cryptography API (JCA/JCE) names its algorithms in string literals:
``KeyPairGenerator.getInstance("RSA")``. This analyzer splits a file into tokens
(comments, strings, text blocks and character literals are handled, so nothing
inside them is mistaken for code), resolves class names through the file's
``import`` statements, and reads those literals. It is not a Java parser and does
no type inference.

A class name is resolved only when the file imports it (by name, or through a
wildcard import of exactly one package that has it) or writes it fully
qualified. A name the file declares itself, or imports from somewhere else, is
never resolved. An algorithm given as a ``String`` constant or field of the same
file is followed (written bare, as ``this.name``, or as ``Nested.NAME`` of a class
declared in the file), as are concatenations of literals and constants and the two
branches of a conditional expression; anything else is reported as "not statically resolved" for the
factories that are always public-key (KeyPairGenerator, Signature, KeyAgreement,
KEM) and not reported at all for ``Cipher``, which is mostly symmetric.

There are no migration recipes for Java: every finding goes to expert review.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from kyberlift.scanner.walk import walk_and_analyze

ANALYZER_NAME = "kyberlift-java-analyzer"
ANALYZER_VERSION = "0.4.0"
IGNORED_DIRS = frozenset({"node_modules", "vendor", "third_party", "target", "build", "out", "generated"})
MAX_SNIPPET_LINES = 12

KEYS, KEX, SIGN, ENC, KEM, TLS, UNKNOWN = (
    "KEY_GENERATION",
    "KEY_ESTABLISHMENT",
    "DIGITAL_SIGNATURE",
    "PUBLIC_KEY_ENCRYPTION",
    "KEY_ENCAPSULATION",
    "TLS_CONFIGURATION",
    "UNKNOWN",
)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    algorithm: str
    purpose: str
    operation: str


# JCA factories whose getInstance(String) names an algorithm, and what each one does with it.
FACTORIES = {
    "java.security.KeyPairGenerator": "key-generation",
    "java.security.KeyFactory": "key-import",
    "java.security.Signature": "sign-or-verify",
    "javax.crypto.KeyAgreement": "key-agreement",
    "javax.crypto.Cipher": "encrypt-or-decrypt",
    "javax.crypto.KEM": "encapsulate-or-decapsulate",
}
ALWAYS_PUBLIC_KEY = {
    "java.security.KeyPairGenerator",
    "java.security.Signature",
    "javax.crypto.KeyAgreement",
    "javax.crypto.KEM",
}
SSL_CONTEXT = "javax.net.ssl.SSLContext"
# Other entry points that create a TLS context with the JDK's default named groups.
TLS_ENTRY_POINTS = {
    "org.apache.http.ssl.SSLContexts": {"createDefault", "createSystemDefault", "custom"},
    "org.apache.hc.core5.ssl.SSLContexts": {"createDefault", "createSystemDefault", "custom"},
    "java.net.http.HttpClient": {"newHttpClient", "newBuilder"},
    "javax.net.ssl.SSLSocketFactory": {"getDefault"},
    "javax.net.ssl.SSLServerSocketFactory": {"getDefault"},
}
# HTTP clients created with `new`, whose TLS uses the JDK's default named groups. OkHttp's ConnectionSpec
# picks TLS versions and cipher suites, never the key exchange groups, so a spec does not change this.
HTTP_CLIENT_CLASSES = {"okhttp3.OkHttpClient": {(), ("Builder",)}}

_BC = "org.bouncycastle.crypto."
BOUNCY_CASTLE: dict[str, Rule] = {
    _BC + "generators.RSAKeyPairGenerator": Rule("java-rsa-key", "RSA", KEYS, "key-generation"),
    _BC + "generators.ECKeyPairGenerator": Rule(
        "java-ec-key", "Elliptic curve (ECDSA or ECDH)", KEYS, "key-generation"
    ),
    _BC + "generators.X25519KeyPairGenerator": Rule("java-xdh", "X25519", KEX, "key-generation"),
    _BC + "generators.Ed25519KeyPairGenerator": Rule("java-eddsa", "Ed25519", SIGN, "key-generation"),
    _BC + "signers.Ed25519Signer": Rule("java-eddsa", "Ed25519", SIGN, "sign-or-verify"),
    _BC + "signers.ECDSASigner": Rule("java-ecdsa-sign", "ECDSA", SIGN, "sign-or-verify"),
    _BC + "signers.RSADigestSigner": Rule("java-rsa-sign", "RSA-PKCS1v15", SIGN, "sign-or-verify"),
    _BC + "signers.PSSSigner": Rule("java-rsa-sign", "RSA-PSS", SIGN, "sign-or-verify"),
    _BC + "agreement.X25519Agreement": Rule("java-key-agreement", "X25519", KEX, "key-agreement"),
    _BC + "agreement.ECDHBasicAgreement": Rule("java-key-agreement", "ECDH", KEX, "key-agreement"),
    _BC + "encodings.OAEPEncoding": Rule("java-rsa-encrypt", "RSA-OAEP", ENC, "encrypt-or-decrypt"),
    _BC + "encodings.PKCS1Encoding": Rule("java-rsa-encrypt", "RSA-PKCS1v15", ENC, "encrypt-or-decrypt"),
    _BC + "engines.RSAEngine": Rule("java-rsa-encrypt", "RSA (raw engine)", ENC, "encrypt-or-decrypt"),
    _BC + "engines.RSABlindedEngine": Rule("java-rsa-encrypt", "RSA (raw engine)", ENC, "encrypt-or-decrypt"),
    _BC + "generators.DSAKeyPairGenerator": Rule("java-dsa-key", "DSA", KEYS, "key-generation"),
    _BC + "generators.DHKeyPairGenerator": Rule("java-dh", "Diffie-Hellman", KEX, "key-generation"),
    _BC + "generators.X448KeyPairGenerator": Rule("java-xdh", "X448", KEX, "key-generation"),
    _BC + "generators.Ed448KeyPairGenerator": Rule("java-eddsa", "Ed448", SIGN, "key-generation"),
    _BC + "signers.Ed448Signer": Rule("java-eddsa", "Ed448", SIGN, "sign-or-verify"),
    _BC + "signers.Ed25519ctxSigner": Rule("java-eddsa", "Ed25519", SIGN, "sign-or-verify"),
    _BC + "signers.Ed25519phSigner": Rule("java-eddsa", "Ed25519", SIGN, "sign-or-verify"),
    _BC + "signers.DSASigner": Rule("java-dsa-sign", "DSA", SIGN, "sign-or-verify"),
    _BC + "signers.ECNRSigner": Rule("java-ecdsa-sign", "EC Nyberg-Rueppel", SIGN, "sign-or-verify"),
    _BC + "agreement.X448Agreement": Rule("java-key-agreement", "X448", KEX, "key-agreement"),
    _BC + "agreement.ECDHCBasicAgreement": Rule("java-key-agreement", "ECDH", KEX, "key-agreement"),
    _BC + "agreement.DHBasicAgreement": Rule("java-key-agreement", "Diffie-Hellman", KEX, "key-agreement"),
}

# Nimbus JOSE+JWT signer, verifier, encrypter and decrypter classes: the class fixes the algorithm family.
_NIMBUS = "com.nimbusds.jose.crypto."
NIMBUS: dict[str, Rule] = {
    **{_NIMBUS + c: Rule("java-jwt-sign", "RSA (Nimbus JWS: RS256 to PS512)", SIGN, op)
       for c, op in (("RSASSASigner", "sign"), ("RSASSAVerifier", "verify"))},
    **{_NIMBUS + c: Rule("java-jwt-sign", "ECDSA (Nimbus JWS: ES256 to ES512)", SIGN, op)
       for c, op in (("ECDSASigner", "sign"), ("ECDSAVerifier", "verify"))},
    **{_NIMBUS + c: Rule("java-jwt-sign", "Ed25519 (Nimbus JWS: EdDSA)", SIGN, op)
       for c, op in (("Ed25519Signer", "sign"), ("Ed25519Verifier", "verify"))},
    **{_NIMBUS + c: Rule("java-rsa-encrypt", "RSA-OAEP or RSA1_5 (Nimbus JWE)", ENC, op)
       for c, op in (("RSAEncrypter", "encrypt"), ("RSADecrypter", "decrypt"))},
    **{_NIMBUS + c: Rule("java-key-agreement", f"{alg} (Nimbus JWE, ECDH-ES)", KEX, op)
       for c, alg, op in (("ECDHEncrypter", "ECDH", "encrypt"), ("ECDHDecrypter", "ECDH", "decrypt"),
                          ("X25519Encrypter", "X25519", "encrypt"), ("X25519Decrypter", "X25519", "decrypt"))},
}  # fmt: skip

# JWT libraries: the constant (or factory method) names the algorithm.
JWT_CONSTANT_CLASSES = {
    "io.jsonwebtoken.SignatureAlgorithm",
    "com.nimbusds.jose.JWSAlgorithm",
    # Spring Security's own names: the SignatureAlgorithm enum and the JwsAlgorithms string constants.
    "org.springframework.security.oauth2.jose.jws.SignatureAlgorithm",
    "org.springframework.security.oauth2.jose.jws.JwsAlgorithms",
}
JWT_SIG_HOLDER = "io.jsonwebtoken.Jwts"  # Jwts.SIG.RS256
JWT_AUTH0 = "com.auth0.jwt.algorithms.Algorithm"  # Algorithm.RSA256(key)
JWT_NAMES = {
    **dict.fromkeys(("RS256", "RS384", "RS512"), "RSA-PKCS1v15"),
    **dict.fromkeys(("PS256", "PS384", "PS512"), "RSA-PSS"),
    **dict.fromkeys(("ES256", "ES256K", "ES384", "ES512"), "ECDSA"),
    **dict.fromkeys(("EdDSA", "Ed25519"), "Ed25519"),
}
AUTH0_NAMES = {
    **dict.fromkeys(("RSA256", "RSA384", "RSA512"), "RSA-PKCS1v15"),
    **dict.fromkeys(("ECDSA256", "ECDSA256K", "ECDSA384", "ECDSA512"), "ECDSA"),
}

KNOWN = {
    *FACTORIES, SSL_CONTEXT, *TLS_ENTRY_POINTS, *BOUNCY_CASTLE, *NIMBUS, *HTTP_CLIENT_CLASSES,
    *JWT_CONSTANT_CLASSES, JWT_SIG_HOLDER, JWT_AUTH0,
}  # fmt: skip
# Classes whose import, with no finding, is worth an informational note.
NOTEWORTHY = {*BOUNCY_CASTLE, *NIMBUS, *JWT_CONSTANT_CLASSES, JWT_SIG_HOLDER, JWT_AUTH0}
_BY_SIMPLE: dict[str, list[str]] = {}
for _fqn in sorted(KNOWN):
    _BY_SIMPLE.setdefault(_fqn.rsplit(".", 1)[1], []).append(_fqn)

WATCHED_PREFIXES = {
    "org.bouncycastle.": "Bouncy Castle",
    "io.jsonwebtoken.": "JWT (jjwt)",
    "com.nimbusds.jose.": "JWT (Nimbus JOSE)",
    "com.auth0.jwt.": "JWT (auth0)",
}
HYBRID_GROUP_MARKERS = ("mlkem", "kyber")
_PQ = re.compile(r"^(ML-KEM|ML-DSA|SLH-DSA|KYBER|DILITHIUM|SPHINCS|FALCON|HSS/LMS|LMS|XMSS)", re.IGNORECASE)


def classify_algorithm(factory: str, name: str) -> Rule | None:
    """The rule for one JCA standard algorithm name, or None when it is symmetric or not recognised."""
    op = FACTORIES[factory]
    n = name.strip().upper()
    if _PQ.match(n):
        return Rule("java-pq", name, KEM if "KEM" in n or "KYBER" in n else SIGN, op)
    if factory == "javax.crypto.Cipher":
        head = n.split("/", 1)[0]
        if head == "RSA":
            return Rule("java-rsa-encrypt", f"RSA ({name})", ENC, op)
        if head.startswith("ECIES"):
            return Rule("java-ecies", f"ECIES ({name})", ENC, op)
        return None
    if factory == "java.security.Signature":
        if n in {"RSASSA-PSS"} or "WITHRSA" in n:
            return Rule("java-rsa-sign", f"RSA ({name})", SIGN, op)
        # Bouncy Castle's provider adds PLAIN-ECDSA and CVC-ECDSA (other encodings of the same ECDSA
        # signature) and ECDDSA (deterministic ECDSA).
        if any(w in n for w in ("WITHECDSA", "WITHPLAIN-ECDSA", "WITHCVC-ECDSA", "WITHECDDSA")) or n in {
            "ECDSA",
            "ECDDSA",
        }:
            return Rule("java-ecdsa-sign", f"ECDSA ({name})", SIGN, op)
        if "WITHDSA" in n or "WITHDDSA" in n or n in {"DSA", "DDSA"}:
            return Rule("java-dsa-sign", f"DSA ({name})", SIGN, op)
        if n in {"ED25519", "ED448", "EDDSA"}:
            return Rule("java-eddsa", name, SIGN, op)
        return None
    if factory in {"javax.crypto.KeyAgreement", "javax.crypto.KEM"}:
        if n in {"ECDH", "ECDHC", "ECMQV", "DH", "DIFFIEHELLMAN", "X25519", "X448", "XDH", "DHKEM"}:
            return Rule("java-key-agreement", name, KEX, op)
        # Bouncy Castle: the agreement followed by the KDF applied to its output, "ECDHWITHSHA256KDF".
        head = n.split("WITH", 1)[0]
        if "WITH" in n and head in {"ECDH", "ECCDH", "ECDHC", "ECMQV", "DH", "X25519", "X448", "XDH"}:
            return Rule("java-key-agreement", name, KEX, op)
        return None
    # KeyPairGenerator creates keys; KeyFactory converts existing ones, which says nothing about their use.
    keys = UNKNOWN if factory == "java.security.KeyFactory" else KEYS
    if n in {"RSA", "RSASSA-PSS"}:
        return Rule("java-rsa-key", "RSA", keys, op)
    if n in {"EC", "ECDSA", "ECDH", "ECDHC", "ECMQV"}:  # ECDHC and ECMQV: Bouncy Castle names
        return Rule("java-ec-key", "Elliptic curve (ECDSA or ECDH)", keys, op)
    if n == "DSA":
        return Rule("java-dsa-key", "DSA", keys, op)
    if n in {"DH", "DIFFIEHELLMAN"}:
        return Rule("java-dh", "Diffie-Hellman", KEX, op)
    if n in {"X25519", "X448", "XDH"}:
        return Rule("java-xdh", name, KEX, op)
    if n in {"ED25519", "ED448", "EDDSA"}:
        return Rule("java-eddsa", name, SIGN, op)
    return None


# ---- tokens ----


@dataclass(frozen=True)
class Tok:
    kind: str  # "id", "str", "num", "char" or "p" (punctuation)
    text: str  # identifier, decoded string value, or the punctuation character
    line: int
    col: int


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "s": " ", "0": "\0", '"': '"', "'": "'", "\\": "\\"}


def tokenize(src: str) -> tuple[list[Tok], str | None]:
    """Tokens of a Java file. Never raises; an unterminated literal or comment ends the scan with a message."""
    toks: list[Tok] = []
    i, n, line, col = 0, len(src), 1, 1

    def advance(k: int) -> None:
        nonlocal i, line, col
        for ch in src[i : i + k]:
            if ch == "\n":
                line, col = line + 1, 1
            else:
                col += 1
        i += k

    while i < n:
        ch = src[i]
        if ch in " \t\r\n\f":
            advance(1)
        elif src.startswith("//", i):
            end = src.find("\n", i)
            advance((end if end != -1 else n) - i)
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end == -1:
                return toks, f"line {line}: unterminated comment"
            advance(end + 2 - i)
        elif src.startswith('"""', i):
            end = src.find('"""', i + 3)
            while end != -1 and src[end - 1] == "\\":
                end = src.find('"""', end + 1)
            if end == -1:
                return toks, f"line {line}: unterminated text block"
            toks.append(Tok("str", src[i + 3 : end], line, col))
            advance(end + 3 - i)
        elif ch == '"' or ch == "'":
            j, out = i + 1, []
            while j < n and src[j] != ch and src[j] != "\n":
                if src[j] == "\\" and j + 1 < n:
                    out.append(_ESCAPES.get(src[j + 1], src[j + 1]))
                    j += 2
                else:
                    out.append(src[j])
                    j += 1
            if j >= n or src[j] != ch:
                return toks, f"line {line}: unterminated {'string' if ch == chr(34) else 'character'} literal"
            toks.append(Tok("str" if ch == '"' else "char", "".join(out), line, col))
            advance(j + 1 - i)
        elif ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            toks.append(Tok("id", src[i:j], line, col))
            advance(j - i)
        elif ch.isdigit():
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "._"):
                j += 1
            toks.append(Tok("num", src[i:j], line, col))
            advance(j - i)
        else:
            toks.append(Tok("p", ch, line, col))
            advance(1)
    return toks, None


# ---- one file ----


@dataclass
class _File:
    rel: str
    lines: list[str]
    toks: list[Tok]
    in_test: bool
    partial: bool
    imports: dict[str, str] = field(default_factory=dict)  # simple name -> fully qualified name
    import_lines: dict[str, int] = field(default_factory=dict)
    wildcards: set[str] = field(default_factory=set)
    static_members: dict[str, str] = field(default_factory=dict)  # member -> class, from import static C.m
    static_wildcards: set[str] = field(default_factory=set)  # import static C.*
    declared: set[str] = field(default_factory=set)
    constants: dict[str, str] = field(default_factory=dict)
    array_constants: dict[str, list[str]] = field(default_factory=dict)  # String[] X = {"a", "b"}
    hit: set[str] = field(default_factory=set)
    out: list[dict[str, Any]] = field(default_factory=list)

    def snippet(self, start: int, end: int) -> str:
        end = min(end, len(self.lines))
        chosen = self.lines[start - 1 : min(end, start + MAX_SNIPPET_LINES - 1)]
        return "\n".join((ln[:240] + "…") if len(ln) > 240 else ln for ln in chosen)

    def emit(self, first: Tok, last: Tok, rule: Rule, symbol: str, kind: str, evidence: str, confidence: str,
             assumptions: list[str] | None = None, attrs: dict[str, Any] | None = None) -> None:  # fmt: skip
        self.hit.add(symbol)
        self.out.append(
            {
                "language": "java", "rule_id": rule.rule_id, "file_path": self.rel,
                "start_line": first.line, "end_line": last.line, "start_column": first.col,
                "algorithm": rule.algorithm, "cryptographic_purpose": rule.purpose,
                "library": symbol.rsplit(".", 2)[0] if symbol.count(".") >= 2 else symbol,
                "symbol": symbol, "operation": rule.operation, "detection_kind": kind, "evidence_type": evidence,
                "snippet": self.snippet(first.line, last.line), "confidence": confidence,
                "attributes": {**(attrs or {}), **({"partial_parse": True} if self.partial else {})},
                "assumptions": assumptions or [], "in_test_file": self.in_test,
            }
        )  # fmt: skip

    def resolve(self, simple: str) -> str | None:
        """Fully qualified name of a class written by its simple name, when the imports settle it."""
        if simple in self.declared:
            return None
        if simple in self.imports:
            fqn = self.imports[simple]
            return fqn if fqn in KNOWN else None
        candidates = [f for f in _BY_SIMPLE.get(simple, []) if f.rsplit(".", 1)[0] in self.wildcards]
        return candidates[0] if len(candidates) == 1 else None


def _is(tok: Tok | None, kind: str, text: str | None = None) -> bool:
    return tok is not None and tok.kind == kind and (text is None or tok.text == text)


def _header(f: _File) -> None:
    """Imports, the type names this file declares, and its String constants."""
    t = f.toks
    assigned: dict[str, int] = {}
    for i, tok in enumerate(t):
        nxt = t[i + 1] if i + 1 < len(t) else None
        if tok.kind != "id":
            continue
        if tok.text == "import" and (i == 0 or _is(t[i - 1], "p", ";") or _is(t[i - 1], "p", "}")):
            j = i + 1
            static = _is(t[j] if j < len(t) else None, "id", "static")
            j += static
            parts: list[str] = []
            while j < len(t) and not _is(t[j], "p", ";"):
                if t[j].kind == "id" or _is(t[j], "p", "*"):
                    parts.append(t[j].text)
                j += 1
            if not parts:
                continue
            if static:
                if parts[-1] == "*":
                    f.static_wildcards.add(".".join(parts[:-1]))
                else:
                    f.static_members[parts[-1]] = ".".join(parts[:-1])
                continue
            if parts[-1] == "*":
                f.wildcards.add(".".join(parts[:-1]))
            else:
                fqn = ".".join(parts)
                if f.imports.get(parts[-1], fqn) != fqn:
                    f.declared.add(parts[-1])  # imported twice from different places: ambiguous
                f.imports[parts[-1]] = fqn
                f.import_lines.setdefault(fqn, tok.line)
        elif (
            tok.text in {"class", "interface", "enum", "record"}
            and _is(nxt, "id")
            and not _is(t[i - 1] if i else None, "p", ".")
        ):
            f.declared.add(nxt.text)  # type: ignore[union-attr]
        elif _is(nxt, "p", "=") and not _is(t[i + 2] if i + 2 < len(t) else None, "p", "="):
            assigned[tok.text] = assigned.get(tok.text, 0) + 1
            prev = t[i - 1] if i else None
            value = t[i + 2] if i + 2 < len(t) else None
            if _is(prev, "id", "String") and _is(value, "str") and _is(t[i + 3] if i + 3 < len(t) else None, "p", ";"):
                f.constants[tok.text] = value.text  # type: ignore[union-attr]
            elif i >= 3 and _is(t[i - 1], "p", "]") and _is(t[i - 2], "p", "[") and _is(t[i - 3], "id", "String"):
                strings = _array_initializer(t, i + 2)
                if strings is not None:
                    f.array_constants[tok.text] = strings
    for name, count in assigned.items():
        if count > 1:
            f.constants.pop(name, None)  # reassigned somewhere: not a constant
            f.array_constants.pop(name, None)


def _array_initializer(t: list[Tok], k: int) -> list[str] | None:
    """{"a", "b"} or new String[] {"a", "b"} starting at t[k] and ending with ";": the strings, else None."""
    if _is(t[k] if k < len(t) else None, "id", "new"):
        if not (
            k + 3 < len(t) and _is(t[k + 1], "id", "String") and _is(t[k + 2], "p", "[") and _is(t[k + 3], "p", "]")
        ):
            return None
        k += 4
    if not _is(t[k] if k < len(t) else None, "p", "{"):
        return None
    out: list[str] = []
    j = k + 1
    while j < len(t) and not _is(t[j], "p", "}"):
        if t[j].kind == "str":
            out.append(t[j].text)
        elif not _is(t[j], "p", ","):
            return None  # anything but string literals: not settled by the source
        j += 1
    if j + 1 >= len(t) or not _is(t[j + 1], "p", ";") or not out:
        return None
    return out


def _chain(t: list[Tok], i: int) -> tuple[list[Tok], int]:
    """The dotted name starting at t[i]: its identifier tokens and the index after it."""
    parts = [t[i]]
    j = i + 1
    while j + 1 < len(t) and _is(t[j], "p", ".") and t[j + 1].kind == "id":
        parts.append(t[j + 1])
        j += 2
    return parts, j


def _closing(t: list[Tok], open_index: int) -> int:
    depth = 0
    for j in range(open_index, len(t)):
        if _is(t[j], "p", "(") or _is(t[j], "p", "{") or _is(t[j], "p", "["):
            depth += 1
        elif _is(t[j], "p", ")") or _is(t[j], "p", "}") or _is(t[j], "p", "]"):
            depth -= 1
            if depth == 0:
                return j
    return len(t) - 1


def _arguments(t: list[Tok], open_index: int) -> list[list[Tok]]:
    """The tokens of each top-level argument of the call whose "(" is at open_index."""
    args: list[list[Tok]] = [[]]
    depth = 0
    for j in range(open_index + 1, len(t)):
        tok = t[j]
        if tok.kind == "p" and tok.text in "([{":
            depth += 1
        elif tok.kind == "p" and tok.text in ")]}":
            if depth == 0:
                return args if any(args) else []
            depth -= 1
        elif depth == 0 and _is(tok, "p", ","):
            args.append([])
            continue
        args[-1].append(tok)
    return args


def _constant_name(f: _File, op: list[Tok]) -> str | None:
    """NAME, this.NAME, or Nested.NAME (a class declared in this file): the constant's name, else None."""
    if not op or len(op) % 2 == 0 or any(not _is(x, "p", ".") for x in op[1::2]):
        return None
    ids = op[::2]
    if any(x.kind != "id" for x in ids):
        return None
    qualifiers = [x.text for x in ids[:-1]]
    if qualifiers == ["this"] or all(q in f.declared for q in qualifiers):
        return ids[-1].text
    return None


def _operands(toks: list[Tok]) -> list[list[Tok]] | None:
    parts: list[list[Tok]] = [[]]
    for tok in toks:
        if _is(tok, "p", "+"):
            parts.append([])
        else:
            parts[-1].append(tok)
    return None if any(not p for p in parts) else parts


def _concat(f: _File, toks: list[Tok]) -> tuple[str | None, bool]:
    """ "A" + CONST + "B": the joined value, and whether a constant was involved. None if anything else."""
    parts = _operands(toks)
    if not parts:
        return None, False
    out, used_const = [], False
    for op in parts:
        name = _constant_name(f, op)
        if len(op) == 1 and op[0].kind == "str":
            out.append(op[0].text)
        elif name is not None and name in f.constants:
            out.append(f.constants[name])
            used_const = True
        else:
            return None, False
    return "".join(out), used_const


def _argument_values(f: _File, toks: list[Tok]) -> tuple[list[str] | None, str]:
    """Every value a String argument can have, when the source settles it. Returns (values, how):
    how is "literal", "constant", "concatenation", "conditional" or "unresolved"."""
    depth, question = 0, -1
    for k, tok in enumerate(toks):
        if tok.kind == "p" and tok.text in "([{":
            depth += 1
        elif tok.kind == "p" and tok.text in ")]}":
            depth -= 1
        elif depth == 0 and _is(tok, "p", "?"):
            question = k
            break
    if question != -1:
        nested, colon = 0, -1
        for k in range(question + 1, len(toks)):
            if _is(toks[k], "p", "?"):
                nested += 1
            elif _is(toks[k], "p", ":"):
                if nested == 0:
                    colon = k
                    break
                nested -= 1
        if colon == -1:
            return None, "unresolved"
        a, _ = _concat(f, toks[question + 1 : colon])
        b, _ = _concat(f, toks[colon + 1 :])
        if a is None or b is None:
            return None, "unresolved"
        return sorted({a, b}), "conditional"
    value, used_const = _concat(f, toks)
    if value is None:
        return None, "unresolved"
    if len(_operands(toks) or []) > 1:
        return [value], "concatenation"
    return [value], "constant" if used_const else "literal"


def _first_argument(f: _File, open_index: int) -> tuple[list[str] | None, str]:
    args = _arguments(f.toks, open_index)
    return _argument_values(f, args[0]) if args else (None, "unresolved")


def _scan(f: _File) -> None:
    t = f.toks
    i = 0
    while i < len(t):
        tok = t[i]
        prev = t[i - 1] if i else None
        if tok.kind != "id" or _is(prev, "p", "."):
            # A member reached through a call result: context().getParams().setNamedGroups(...)
            if (
                tok.kind == "id"
                and tok.text == "setNamedGroups"
                and _is(t[i + 1] if i + 1 < len(t) else None, "p", "(")
            ):
                _named_groups(f, i)
            i += 1
            continue
        if tok.text in {"import", "package"}:
            while i < len(t) and not _is(t[i], "p", ";"):
                i += 1
            continue
        parts, end = _chain(t, i)
        names = [p.text for p in parts]
        cls: str | None = None
        rest: list[Tok] = []
        for k in range(len(names), 1, -1):  # a fully qualified name written inline
            if ".".join(names[:k]) in KNOWN:
                cls, rest = ".".join(names[:k]), parts[k:]
                break
        if cls is None:
            cls, rest = f.resolve(names[0]), parts[1:]
        if cls is None and names[0] not in f.declared:
            # import static io.jsonwebtoken.SignatureAlgorithm.RS256 (or .*): the bare member name.
            owner = f.static_members.get(names[0])
            if owner is None:
                owners = [c for c in f.static_wildcards if c in JWT_CONSTANT_CLASSES and names[0] in JWT_NAMES]
                owner = owners[0] if len(owners) == 1 else None
            if owner in KNOWN:
                cls, rest = owner, parts[:1]
        if cls is not None:
            _use(f, cls, parts[0], rest, end, _is(prev, "id", "new"))
        elif names[-1] == "setNamedGroups" and len(names) > 1 and _is(t[end] if end < len(t) else None, "p", "("):
            _named_groups(f, end - 1)  # params.setNamedGroups(new String[] {"x25519"})
        elif names == ["System", "setProperty"] and "System" not in f.declared and "System" not in f.imports:
            _system_property(f, parts[0], end)
        i = end
    for fqn, line in sorted(f.import_lines.items(), key=lambda kv: kv[1]):
        label = next((v for k, v in WATCHED_PREFIXES.items() if fqn.startswith(k)), None)
        if fqn in NOTEWORTHY:
            label = label or fqn
        if label is None or any(h.startswith(fqn) for h in f.hit):
            continue
        tok = Tok("id", "import", line, 1)
        f.out.append(
            {
                "language": "java", "rule_id": "java-import-only", "file_path": f.rel, "start_line": line,
                "end_line": line, "start_column": 1, "algorithm": label, "cryptographic_purpose": UNKNOWN,
                "library": fqn.rsplit(".", 1)[0], "symbol": fqn, "operation": "", "detection_kind": "IMPORT_ONLY",
                "evidence_type": "TOKEN_IMPORT", "snippet": f.snippet(tok.line, tok.line), "confidence": "LOW",
                "attributes": {},
                "assumptions": ["Class is imported but no supported cryptographic operation was detected in this file."],
                "in_test_file": f.in_test,
            }
        )  # fmt: skip


def _use(f: _File, cls: str, first: Tok, rest: list[Tok], end: int, after_new: bool) -> None:
    t = f.toks
    call = _is(t[end] if end < len(t) else None, "p", "(")
    last = t[_closing(t, end)] if call else (rest[-1] if rest else first)
    member = [r.text for r in rest]
    if cls in FACTORIES and member == ["getInstance"] and call:
        values, how = _first_argument(f, end)
        symbol = cls + ".getInstance"
        if values is None:
            if cls in ALWAYS_PUBLIC_KEY:
                f.emit(first, last, Rule("java-jca-unresolved", f"{cls.rsplit('.', 1)[1]} (algorithm not statically resolved)",
                                         UNKNOWN, FACTORIES[cls]), symbol, "CONFIRMED_CALL", "TOKEN_CALL", "LOW",
                       ["The algorithm name is not a string literal or a String constant of this file."])  # fmt: skip
            return
        notes = {
            "constant": ["The algorithm name comes from a String constant declared in this file."],
            "concatenation": ["The algorithm name is joined from literals or constants of this file."],
            "conditional": ["The algorithm name is one of the two branches of a conditional; both are reported."],
        }.get(how, [])
        for value in values:
            rule = classify_algorithm(cls, value)
            if rule is not None:
                f.emit(
                    first, last, rule, symbol, "CONFIRMED_CALL", "TOKEN_CALL", "HIGH", notes, {"jca_algorithm": value}
                )
        return
    if cls == SSL_CONTEXT and call and member in (["getInstance"], ["getDefault"]):
        protocols, _ = _first_argument(f, end) if member == ["getInstance"] else (None, "")
        protocol = protocols[0] if protocols and len(protocols) == 1 else None
        f.emit(first, last, Rule("java-tls-context", "TLS key exchange (JDK default named groups)", TLS, "context-creation"),
               f"{cls}.{member[0]}", "CONFIRMED_CALL", "TOKEN_CALL", "HIGH", None,
               {"protocol": protocol} if protocol else {})  # fmt: skip
        return
    if cls in TLS_ENTRY_POINTS and call and len(member) == 1 and member[0] in TLS_ENTRY_POINTS[cls]:
        http = cls == "java.net.http.HttpClient"
        f.emit(first, last, Rule("java-tls-context", "TLS key exchange (JDK default named groups)", TLS, "context-creation"),
               f"{cls}.{member[0]}", "CONFIRMED_CALL", "TOKEN_CALL", "MEDIUM" if http else "HIGH",
               ["An HTTP client uses TLS only for https:// addresses; the addresses are not checked."] if http else
               ["The context is built with the JDK's default TLS settings unless they are changed later."])  # fmt: skip
        return
    if cls in BOUNCY_CASTLE and after_new and not member and call:
        f.emit(first, last, BOUNCY_CASTLE[cls], cls, "CONFIRMED_CALL", "TOKEN_NEW", "HIGH")
        return
    if cls in NIMBUS and after_new and not member and call:
        f.emit(first, last, NIMBUS[cls], cls, "CONFIRMED_CALL", "TOKEN_NEW", "HIGH",
               ["The Nimbus class fixes the algorithm family; the exact JWS or JWE algorithm is chosen by the "
                "header or key it is used with."])  # fmt: skip
        return
    if cls in HTTP_CLIENT_CLASSES and after_new and call and tuple(member) in HTTP_CLIENT_CLASSES[cls]:
        f.emit(first, last, Rule("java-tls-context", "TLS key exchange (JDK default named groups, through OkHttp)",
                                 TLS, "http-client"),
               cls + ("." + ".".join(member) if member else ""), "CONFIRMED_CALL", "TOKEN_NEW", "MEDIUM",
               ["An HTTP client uses TLS only for https:// addresses; the addresses are not checked.",
                "OkHttp uses the platform's TLS provider; on a standard JDK that is JSSE with its default named "
                "groups unless jdk.tls.namedGroups is set."])  # fmt: skip
        return
    alg: str | None = None
    named = ""
    if cls in JWT_CONSTANT_CLASSES and member:  # SignatureAlgorithm.RS256, or SignatureAlgorithm.RS256.getName()
        named = member[0]
        alg = JWT_NAMES.get(named)
    elif cls == JWT_SIG_HOLDER and len(member) == 2 and member[0] == "SIG":
        named = member[1]
        alg = JWT_NAMES.get(named)
    elif cls == JWT_AUTH0 and len(member) == 1 and call:
        named = member[0]
        alg = AUTH0_NAMES.get(named)
    if alg is not None:
        f.emit(first, rest[-1], Rule("java-jwt-sign", f"{alg} ({named})", SIGN, "sign-or-verify"),
               cls + "." + ".".join(member), "API_REFERENCE", "TOKEN_SELECTOR", "HIGH",
               ["The constant names the algorithm; the signing happens inside the library."],
               {"jwt_algorithm": named})  # fmt: skip


def _system_property(f: _File, first: Tok, open_index: int) -> None:
    """System.setProperty("jdk.tls.namedGroups", "...") sets the JDK-wide TLS named groups."""
    t = f.toks
    if not _is(t[open_index] if open_index < len(t) else None, "p", "("):
        return
    args = _arguments(t, open_index)
    if len(args) != 2:
        return
    key, _ = _argument_values(f, args[0])
    value, _ = _argument_values(f, args[1])
    if key != ["jdk.tls.namedGroups"] or not value or len(value) != 1:
        return
    names = [n.strip() for n in value[0].split(",") if n.strip()]
    if not names:
        return
    hybrid = any(m in n.lower() for n in names for m in HYBRID_GROUP_MARKERS)
    classical = any(not any(m in n.lower() for m in HYBRID_GROUP_MARKERS) for n in names)
    f.emit(first, t[_closing(t, open_index)],
           Rule("java-tls-named-groups", "TLS named groups: " + ", ".join(names), TLS, "key-exchange-group-selection"),
           "java.lang.System.setProperty(jdk.tls.namedGroups)", "CONFIGURATION", "TOKEN_CALL", "HIGH",
           ["Set as a system property, this applies to every TLS connection the JVM makes after it is set."],
           {"named_groups": names, "hybrid_listed": hybrid, "classical_listed": classical, "set_via": "system property"})  # fmt: skip


def _named_groups(f: _File, i: int) -> None:
    if "javax.net.ssl" not in f.wildcards and not any(v.startswith("javax.net.ssl.") for v in f.imports.values()):
        return
    t = f.toks
    close = _closing(t, i + 1)
    inner = t[i + 2 : close]
    names = [x.text for x in inner if x.kind == "str"]
    literal_only = all(
        x.kind == "str" or (x.kind == "p" and x.text in "[]{},") or (x.kind == "id" and x.text in {"new", "String"})
        for x in inner
    )
    extra: dict[str, Any] = {}
    note: list[str] = []
    constant = _constant_name(f, inner)
    if constant is not None and constant in f.array_constants:  # setNamedGroups(GROUPS)
        names, literal_only = f.array_constants[constant], True
        extra = {"named_groups_constant": constant}
        note = [f"The group names come from the String[] constant {constant} of this file, assigned once."]
    if not names or not literal_only:
        return
    hybrid = any(m in n.lower() for n in names for m in HYBRID_GROUP_MARKERS)
    classical = any(not any(m in n.lower() for m in HYBRID_GROUP_MARKERS) for n in names)
    f.emit(t[i], t[close], Rule("java-tls-named-groups", "TLS named groups: " + ", ".join(names), TLS,
                                "key-exchange-group-selection"), "javax.net.ssl.SSLParameters.setNamedGroups",
           "HEURISTIC_METHOD_CALL", "TOKEN_METHOD_CALL", "MEDIUM",
           ["The receiver is not resolved; setNamedGroups is matched by name in a file that imports javax.net.ssl.",
            *note],
           {"named_groups": names, "hybrid_listed": hybrid, "classical_listed": classical, **extra})  # fmt: skip


# Standard JCA signature names ("SHA256withRSA", "SHA384WithRSAEncryption", "SHA256withECDSA"). As string
# literals they are almost always algorithm identifiers, wherever they are used: a certificate signer
# builder, a constant, a lookup table.
_SIGNATURE_NAME = re.compile(
    r"^(SHA(1|224|256|384|512)|SHA3-(224|256|384|512))WITH(RSA(ENCRYPTION|ANDMGF1|/PSS)?|ECDSA|DSA|PLAIN-ECDSA|CVC-ECDSA|ECDDSA)$"
)


def _signature_names(f: _File) -> None:
    """Signature names and RSA cipher transformations written as string literals on lines nothing else reported."""
    covered = {
        line for r in f.out if r["rule_id"] != "java-import-only" for line in range(r["start_line"], r["end_line"] + 1)
    }
    # A name already reported where it is used, through a constant or field, is not reported again.
    used = {r["algorithm"].upper() for r in f.out}
    seen: set[tuple[int, str]] = set()  # each distinct name once per line: a ? "SHA256withECDSA" : "SHA256withRSA"
    for tok in f.toks:
        if tok.kind != "str" or tok.line in covered:
            continue
        name = tok.text.strip().upper()
        if _SIGNATURE_NAME.match(name) or name == "RSASSA-PSS":
            factory, what = "java.security.Signature", "signature algorithm name"
        elif name.startswith("RSA/"):  # a Cipher transformation; a bare "RSA" could equally be a key factory
            factory, what = "javax.crypto.Cipher", "RSA cipher transformation"
        else:
            continue
        if (tok.line, name) in seen or any(a.endswith(f"({name})") for a in used):
            continue
        seen.add((tok.line, name))
        rule = classify_algorithm(factory, tok.text.strip())
        if rule is None:
            continue
        f.emit(tok, tok, rule, factory, "API_REFERENCE", "TOKEN_STRING_LITERAL", "MEDIUM",
               [f"A standard JCA {what} is written as a string literal; the call that uses it was not resolved, "
                "so where it is used is not shown here."],
               {"jca_name": tok.text.strip()})  # fmt: skip


# Maven and Gradle test source sets, and the conventional name of a project's test-suite module.
_TEST_SOURCE_DIRS = ("/src/test/", "/src/it/", "/src/integration-test/", "/src/testFixtures/")
_TEST_DIRS = frozenset({"testsuite"})


def is_test_path(rel: str) -> bool:
    p = PurePosixPath(rel)
    if p.name.endswith(("Test.java", "Tests.java", "IT.java")):
        return True
    return any(d in f"/{rel}" for d in _TEST_SOURCE_DIRS) or any(part in _TEST_DIRS for part in p.parts[:-1])


def analyze_source(rel: str, src: str) -> tuple[list[dict[str, Any]], str | None]:
    """Findings for one file, and a message when the file could only be read in part."""
    toks, error = tokenize(src)
    in_test = is_test_path(rel)
    f = _File(rel=rel, lines=src.splitlines(), toks=toks, in_test=in_test, partial=error is not None)
    _header(f)
    _scan(f)
    _signature_names(f)
    f.out.sort(key=lambda r: (r["start_line"], r["start_column"], r["rule_id"]))
    return f.out, error


def run_java_analyzer(root: Path, *, max_file_size: int, max_files: int) -> dict[str, Any]:
    """Walk ``root`` and analyse every .java file. Same output shape as the Go analyzer."""
    result = walk_and_analyze(
        root, suffix=".java", ignored_dirs=IGNORED_DIRS, analyze=analyze_source,
        max_file_size=max_file_size, max_files=max_files,
    )  # fmt: skip
    return {
        "language": "java",
        "analyzer": ANALYZER_NAME,
        "analyzer_version": ANALYZER_VERSION,
        "analyzer_runtime": "token-level (no JDK needed)",
        **result,
    }
