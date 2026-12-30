"""Detection-only analyzer for Python source.

It parses files with the standard library ``ast`` module and never imports or
runs them. A finding is produced only for a name that resolves, through the
file's own import statements, to a documented symbol of a known library. A
name that the file also binds itself (assignment, parameter, ``def``, ``class``)
is treated as shadowed and is not resolved, so local code that happens to share
a name with a cryptography API is not reported.

There are no migration recipes for Python: every finding goes to expert review.

Known limits, by design: no type inference (a method called on a key object
is not resolved, apart from a few method names that are specific enough, or
whose arguments are, or a receiver built in the same expression or assigned once
from a known class), no tracking across files, no evaluation of non-literal
arguments other than a module-level constant assigned once, and files are
parsed with the Python that runs Kyberlift, so syntax newer than that
interpreter is reported as a parse error rather than guessed at.
"""

from __future__ import annotations

import ast
import platform
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from kyberlift.scanner.walk import walk_and_analyze

ANALYZER_NAME = "kyberlift-python-analyzer"
ANALYZER_VERSION = "0.4.0"

IGNORED_DIRS = frozenset(
    {"node_modules", "vendor", "third_party", "site-packages", "venv", "env", "__pycache__", "build", "dist"}
)
MAX_SNIPPET_LINES = 12

KEYGEN, KEX, SIGN, ENC, CERT, TLS, UNKNOWN = (
    "KEY_GENERATION",
    "KEY_ESTABLISHMENT",
    "DIGITAL_SIGNATURE",
    "PUBLIC_KEY_ENCRYPTION",
    "CERTIFICATE_USAGE",
    "TLS_CONFIGURATION",
    "UNKNOWN",
)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    algorithm: str
    purpose: str
    operation: str


_HAZMAT = "cryptography.hazmat.primitives.asymmetric."

# Fully qualified name -> rule. Every entry is a documented public symbol of the library named.
SYMBOLS: dict[str, Rule] = {
    # pyca/cryptography
    _HAZMAT + "rsa.generate_private_key": Rule("py-rsa-keygen", "RSA", KEYGEN, "key-generation"),
    _HAZMAT + "dsa.generate_private_key": Rule("py-dsa-keygen", "DSA", KEYGEN, "key-generation"),
    _HAZMAT + "dsa.generate_parameters": Rule("py-dsa-keygen", "DSA", KEYGEN, "parameter-generation"),
    _HAZMAT + "ec.generate_private_key": Rule(
        "py-ec-keygen", "Elliptic curve (ECDSA or ECDH)", KEYGEN, "key-generation"
    ),
    _HAZMAT + "ec.derive_private_key": Rule("py-ec-keygen", "Elliptic curve (ECDSA or ECDH)", KEYGEN, "key-derivation"),
    _HAZMAT + "ec.ECDH": Rule("py-ecdh-agree", "ECDH", KEX, "key-agreement"),
    _HAZMAT + "ec.ECDSA": Rule("py-ecdsa-sign", "ECDSA", SIGN, "sign-or-verify"),
    _HAZMAT + "dh.generate_parameters": Rule("py-dh", "Diffie-Hellman", KEX, "parameter-generation"),
    _HAZMAT + "dh.DHParameterNumbers": Rule("py-dh", "Diffie-Hellman", KEX, "parameters"),
    _HAZMAT + "x25519.X25519PrivateKey.generate": Rule("py-x25519", "X25519", KEX, "key-generation"),
    _HAZMAT + "x25519.X25519PrivateKey.from_private_bytes": Rule("py-x25519", "X25519", KEX, "key-import"),
    _HAZMAT + "x448.X448PrivateKey.generate": Rule("py-x25519", "X448", KEX, "key-generation"),
    _HAZMAT + "ed25519.Ed25519PrivateKey.generate": Rule("py-ed25519", "Ed25519", SIGN, "key-generation"),
    _HAZMAT + "ed25519.Ed25519PrivateKey.from_private_bytes": Rule("py-ed25519", "Ed25519", SIGN, "key-import"),
    _HAZMAT + "ed448.Ed448PrivateKey.generate": Rule("py-ed25519", "Ed448", SIGN, "key-generation"),
    _HAZMAT + "padding.OAEP": Rule("py-rsa-encrypt", "RSA-OAEP", ENC, "encrypt-or-decrypt"),
    _HAZMAT + "padding.PSS": Rule("py-rsa-sign", "RSA-PSS", SIGN, "sign-or-verify"),
    _HAZMAT + "padding.PKCS1v15": Rule("py-rsa-pkcs1v15", "RSA-PKCS1v15", UNKNOWN, "sign-or-encrypt"),
    "cryptography.x509.CertificateBuilder": Rule(
        "py-x509-create", "X.509 (signature algorithm set by the signing key)", CERT, "certificate-issuance"
    ),
    "cryptography.x509.CertificateSigningRequestBuilder": Rule(
        "py-x509-create", "X.509 (signature algorithm set by the signing key)", CERT, "certificate-request"
    ),
    # PyNaCl
    "nacl.public.PrivateKey.generate": Rule("py-nacl-box", "X25519 (NaCl box)", KEX, "key-generation"),
    "nacl.public.Box": Rule("py-nacl-box", "X25519 + XSalsa20-Poly1305 (NaCl box)", ENC, "encrypt-or-decrypt"),
    "nacl.public.SealedBox": Rule(
        "py-nacl-box", "X25519 + XSalsa20-Poly1305 (NaCl sealed box)", ENC, "encrypt-or-decrypt"
    ),
    "nacl.signing.SigningKey.generate": Rule("py-ed25519", "Ed25519 (NaCl)", SIGN, "key-generation"),
    "nacl.signing.SigningKey": Rule("py-ed25519", "Ed25519 (NaCl)", SIGN, "sign"),
    "nacl.signing.VerifyKey": Rule("py-ed25519", "Ed25519 (NaCl)", SIGN, "verify"),
    # paramiko
    "paramiko.RSAKey.generate": Rule("py-ssh-key", "RSA (SSH key)", SIGN, "key-generation"),
    "paramiko.RSAKey.from_private_key_file": Rule("py-ssh-key", "RSA (SSH key)", SIGN, "key-import"),
    "paramiko.RSAKey.from_private_key": Rule("py-ssh-key", "RSA (SSH key)", SIGN, "key-import"),
    "paramiko.RSAKey": Rule("py-ssh-key", "RSA (SSH key)", SIGN, "key-import"),
    "paramiko.ECDSAKey.generate": Rule("py-ssh-key", "ECDSA (SSH key)", SIGN, "key-generation"),
    "paramiko.ECDSAKey.from_private_key_file": Rule("py-ssh-key", "ECDSA (SSH key)", SIGN, "key-import"),
    "paramiko.ECDSAKey": Rule("py-ssh-key", "ECDSA (SSH key)", SIGN, "key-import"),
    "paramiko.Ed25519Key.from_private_key_file": Rule("py-ssh-key", "Ed25519 (SSH key)", SIGN, "key-import"),
    "paramiko.Ed25519Key": Rule("py-ssh-key", "Ed25519 (SSH key)", SIGN, "key-import"),
    "paramiko.DSSKey.generate": Rule("py-ssh-key", "DSA (SSH key)", SIGN, "key-generation"),
    "paramiko.DSSKey.from_private_key_file": Rule("py-ssh-key", "DSA (SSH key)", SIGN, "key-import"),
    "paramiko.DSSKey": Rule("py-ssh-key", "DSA (SSH key)", SIGN, "key-import"),
    # python-ecdsa
    "ecdsa.SigningKey.generate": Rule("py-ecdsa-sign", "ECDSA", SIGN, "key-generation"),
    "ecdsa.SigningKey.from_pem": Rule("py-ecdsa-sign", "ECDSA", SIGN, "key-import"),
    "ecdsa.SigningKey.from_string": Rule("py-ecdsa-sign", "ECDSA", SIGN, "key-import"),
    "ecdsa.VerifyingKey.from_pem": Rule("py-ecdsa-sign", "ECDSA", SIGN, "verify"),
    # pyOpenSSL: PKey().generate_key(TYPE_RSA, n) is matched through its constant argument.
    "OpenSSL.SSL.Context": Rule(
        "py-pyopenssl-context", "TLS key exchange (OpenSSL default groups)", TLS, "context-creation"
    ),
    "OpenSSL.crypto.load_privatekey": Rule(
        "py-key-load", "Private key (algorithm set by the key)", UNKNOWN, "key-import"
    ),
    # cryptography: loading a key whose algorithm is decided by the key itself.
    **{
        f"cryptography.hazmat.primitives.serialization.load_{enc}_{kind}_key": Rule(
            "py-key-load", f"{kind.capitalize()} key (algorithm set by the key)", UNKNOWN, "key-import"
        )
        for enc in ("pem", "der", "ssh")
        for kind in ("private", "public")
    },
    # ssl (standard library)
    "ssl.create_default_context": Rule(
        "py-tls-context", "TLS key exchange (OpenSSL default groups)", TLS, "context-creation"
    ),
    "ssl.SSLContext": Rule("py-tls-context", "TLS key exchange (OpenSSL default groups)", TLS, "context-creation"),
}

# PyCryptodome is importable as Crypto or Cryptodome; the rest of the path is identical.
_PYCRYPTODOME: dict[str, Rule] = {
    "PublicKey.RSA.generate": Rule("py-rsa-keygen", "RSA", KEYGEN, "key-generation"),
    "PublicKey.RSA.import_key": Rule("py-rsa-key-import", "RSA", UNKNOWN, "key-import"),
    "PublicKey.RSA.importKey": Rule("py-rsa-key-import", "RSA", UNKNOWN, "key-import"),
    "PublicKey.ECC.generate": Rule("py-ec-keygen", "Elliptic curve (ECDSA or ECDH)", KEYGEN, "key-generation"),
    "PublicKey.ECC.import_key": Rule("py-ec-keygen", "Elliptic curve (ECDSA or ECDH)", KEYGEN, "key-import"),
    "PublicKey.DSA.generate": Rule("py-dsa-keygen", "DSA", KEYGEN, "key-generation"),
    "Cipher.PKCS1_OAEP.new": Rule("py-rsa-encrypt", "RSA-OAEP", ENC, "encrypt-or-decrypt"),
    "Cipher.PKCS1_v1_5.new": Rule("py-rsa-encrypt", "RSA-PKCS1v15", ENC, "encrypt-or-decrypt"),
    "Signature.pkcs1_15.new": Rule("py-rsa-sign", "RSA-PKCS1v15", SIGN, "sign-or-verify"),
    "Signature.pss.new": Rule("py-rsa-sign", "RSA-PSS", SIGN, "sign-or-verify"),
    "Signature.DSS.new": Rule("py-ecdsa-sign", "ECDSA or DSA (set by the key)", SIGN, "sign-or-verify"),
    "Signature.eddsa.new": Rule("py-ed25519", "EdDSA", SIGN, "sign-or-verify"),
    "Protocol.DH.key_agreement": Rule("py-ecdh-agree", "ECDH", KEX, "key-agreement"),
}
for _prefix in ("Crypto.", "Cryptodome."):
    for _name, _rule in _PYCRYPTODOME.items():
        SYMBOLS[_prefix + _name] = _rule

# pyOpenSSL key type constants, as the first argument of PKey.generate_key.
PYOPENSSL_KEY_TYPES = {
    "OpenSSL.crypto.TYPE_RSA": Rule("py-rsa-keygen", "RSA (pyOpenSSL)", KEYGEN, "key-generation"),
    "OpenSSL.crypto.TYPE_DSA": Rule("py-dsa-keygen", "DSA (pyOpenSSL)", KEYGEN, "key-generation"),
}
# Methods whose name shows what a PKCS#1 v1.5 padding object passed to them is for.
_PADDING_USE = {
    "sign": "py-rsa-sign",
    "verify": "py-rsa-sign",
    "encrypt": "py-rsa-encrypt",
    "decrypt": "py-rsa-encrypt",
}
# OpenSSL cipher-string words that name a classical key exchange (TLS 1.2 and older).
_KEX_WORDS = ("ECDHE", "DHE", "EDH", "kRSA", "kECDHE", "kDHE", "ECDH", "RSA")

# Post-quantum libraries: any call into them is reported as informational.
PQ_PACKAGES = {"oqs": "liboqs (post-quantum)", "pqcrypto": "pqcrypto (post-quantum)"}

# Top-level packages whose import, with no finding, is recorded as an unconfirmed note.
WATCHED = {
    "cryptography": "cryptography",
    "Crypto": "PyCryptodome",
    "Cryptodome": "PyCryptodome",
    "nacl": "PyNaCl",
    "paramiko": "SSH (paramiko)",
    "ecdsa": "ECDSA",
    "jwt": "JWT (PyJWT)",
    "jose": "JWT (python-jose)",
    "OpenSSL": "pyOpenSSL",
    "ssl": "TLS",
    "oqs": "liboqs (post-quantum)",
    "pqcrypto": "pqcrypto (post-quantum)",
}

# JWT algorithm names (RFC 7518 / RFC 8037) that use public-key signatures. HS* are symmetric.
JWT_ALGORITHMS = {
    **{a: Rule("py-jwt-sign", "RSA-PKCS1v15", SIGN, "sign-or-verify") for a in ("RS256", "RS384", "RS512")},
    **{a: Rule("py-jwt-sign", "RSA-PSS", SIGN, "sign-or-verify") for a in ("PS256", "PS384", "PS512")},
    **{a: Rule("py-jwt-sign", "ECDSA", SIGN, "sign-or-verify") for a in ("ES256", "ES256K", "ES384", "ES512")},
    "EdDSA": Rule("py-jwt-sign", "Ed25519", SIGN, "sign-or-verify"),
}
JWT_FUNCTIONS = {"jwt.encode", "jwt.decode", "jose.jwt.encode", "jose.jwt.decode", "jose.jws.sign", "jose.jws.verify"}
# PyJWT's classes behind jwt.encode / jwt.decode, used directly: PyJWT().encode(...), jws.decode(...).
JWT_CLASSES = {"jwt.PyJWT", "jwt.PyJWS", "jwt.api_jwt.PyJWT", "jwt.api_jws.PyJWS"}
JWT_CLASS_METHODS = {"encode", "decode", "decode_complete"}

# paramiko classes whose connect() authenticates with a key when given one.
SSH_CLIENTS = {"paramiko.SSHClient", "paramiko.client.SSHClient", "paramiko.Transport", "paramiko.transport.Transport"}
SSH_TRANSPORTS = {"paramiko.Transport", "paramiko.transport.Transport"}

# HTTP clients that build an ssl context with OpenSSL's defaults inside urllib3. They are reported
# once per file, at the first call, because every call shares the same unseen configuration.
HTTPS_CLIENTS = {
    **{f"requests.{m}": "requests" for m in ("get", "post", "put", "patch", "delete", "head", "options", "request")},
    "requests.Session": "requests", "requests.session": "requests",
    "urllib3.PoolManager": "urllib3", "urllib3.HTTPSConnectionPool": "urllib3", "urllib3.request": "urllib3",
    "urllib3.connection_from_url": "urllib3", "urllib3.util.ssl_.create_urllib3_context": "urllib3",
    "urllib3.util.create_urllib3_context": "urllib3",
}  # fmt: skip

# OpenSSL names of classical elliptic-curve groups accepted by SSLContext.set_ecdh_curve.
HYBRID_GROUP_MARKERS = ("mlkem", "MLKEM", "kyber", "Kyber")


@dataclass
class _File:
    rel: str
    lines: list[str]
    imports: dict[str, str] = field(default_factory=dict)  # local name -> qualified name
    shadowed: set[str] = field(default_factory=set)
    star_modules: list[str] = field(default_factory=list)  # from M import *
    instances: dict[str, str] = field(default_factory=dict)  # name assigned once from Q(...) -> Q
    constants: dict[str, tuple[list[str], int]] = field(default_factory=dict)  # module constant -> strings, line
    https_calls: list[tuple[ast.Call, str]] = field(default_factory=list)  # requests/urllib3 calls, in order
    padding_use: dict[int, str] = field(default_factory=dict)  # id(PKCS1v15() call) -> rule
    top_levels: dict[str, int] = field(default_factory=dict)  # watched top-level package -> import line
    hit: set[str] = field(default_factory=set)
    out: list[dict[str, Any]] = field(default_factory=list)
    in_test: bool = False
    partial: bool = False

    def snippet(self, start: int, end: int) -> str:
        end = min(end, len(self.lines))
        chosen = self.lines[start - 1 : min(end, start + MAX_SNIPPET_LINES - 1)]
        parts = [(ln[:240] + "…") if len(ln) > 240 else ln for ln in chosen]
        if end - start + 1 > MAX_SNIPPET_LINES:
            parts.append("… (truncated)")
        return "\n".join(parts)

    def emit(self, node: ast.AST, rule: Rule, symbol: str, kind: str, evidence: str, confidence: str,
             assumptions: list[str] | None = None, attrs: dict[str, Any] | None = None) -> None:  # fmt: skip
        start = getattr(node, "lineno", 1)
        end = getattr(node, "end_lineno", None) or start
        library = symbol.split(".", 1)[0]
        self.hit.add(library)
        self.out.append(
            {
                "language": "python",
                "rule_id": rule.rule_id,
                "file_path": self.rel,
                "start_line": start,
                "end_line": end,
                "start_column": getattr(node, "col_offset", 0) + 1,
                "algorithm": rule.algorithm,
                "cryptographic_purpose": rule.purpose,
                "library": library,
                "symbol": symbol,
                "operation": rule.operation,
                "detection_kind": kind,
                "evidence_type": evidence,
                "snippet": self.snippet(start, end),
                "confidence": confidence,
                "attributes": {**(attrs or {}), **({"partial_parse": True} if self.partial else {})},
                "assumptions": assumptions or [],
                "in_test_file": self.in_test,
            }
        )


def _equivalent(a: str, b: str) -> bool:
    """PyCryptodome installs as Crypto or Cryptodome with the same API; a try/except fallback
    between the two names one module, not two."""

    def norm(x: str) -> str:
        return "Crypto." + x[len("Cryptodome.") :] if x.startswith("Cryptodome.") else x

    return norm(a) == norm(b)


def _collect_bindings(tree: ast.AST, f: _File) -> None:
    """Import table, and every name the file binds some other way (those are never resolved),
    except a name bound exactly once in the whole file, to something the imports resolve:
    ``new_key = ec.generate_private_key`` is an alias, ``client = paramiko.SSHClient()`` an instance."""

    def bind(local: str, target: str) -> None:
        if local in f.imports and not _equivalent(f.imports[local], target):
            f.shadowed.add(local)  # imported twice from different places: ambiguous
        f.imports.setdefault(local, target)

    stores: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".", 1)[0]
                if top in WATCHED:
                    f.top_levels.setdefault(top, node.lineno)
                # "import a.b" binds "a"; "import a.b as c" binds c to a.b.
                bind(a.asname or top, a.name if a.asname else top)
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                continue  # relative import: this project's own code
            top = node.module.split(".", 1)[0]
            if top in WATCHED:
                f.top_levels.setdefault(top, node.lineno)
            for a in node.names:
                if a.name == "*":
                    f.star_modules.append(node.module)
                else:
                    bind(a.asname or a.name, f"{node.module}.{a.name}")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store | ast.Del):
            stores[node.id] = stores.get(node.id, 0) + 1
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            f.shadowed.add(node.name)
        elif isinstance(node, ast.arg):
            f.shadowed.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            f.shadowed.add(node.name)

    # Simple assignments: alias = resolvable chain, or instance = Resolvable(...).
    simple: dict[str, ast.expr] = {}
    module_level: set[str] = set()
    if isinstance(tree, ast.Module):
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                simple.setdefault(node.targets[0].id, node.value)
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                module_level.add(stmt.targets[0].id)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                module_level.add(stmt.target.id)
                simple.setdefault(stmt.target.id, stmt.value)
    for name, count in stores.items():
        value = simple.get(name)
        if count != 1 or value is None or name in f.imports or name in f.shadowed:
            f.shadowed.add(name)
            continue
        # ALGORITHM = "RS256" at module level, never rebound: a constant whose strings are known.
        strings = _literal_strings(value)
        if name in module_level and strings is not None:
            f.constants[name] = (strings, getattr(value, "lineno", 0))
        f.shadowed.add(name)  # resolved below, if at all, under its own rules
        if isinstance(value, ast.Name | ast.Attribute):
            target = _qualified(value, f)
            if target is not None and target in SYMBOLS:
                f.shadowed.discard(name)
                f.imports[name] = target
        elif isinstance(value, ast.Call):
            target = _qualified(value.func, f)
            if target is not None:
                f.instances[name] = target

    # PKCS#1 v1.5 padding passed straight to sign/verify/encrypt/decrypt says what it is for.
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _PADDING_USE:
            for arg in [*node.args, *(k.value for k in node.keywords)]:
                if isinstance(arg, ast.Call):
                    f.padding_use[id(arg)] = _PADDING_USE[node.func.attr]


def _qualified(node: ast.AST, f: _File) -> str | None:
    """Resolve Name / Attribute chains such as rsa.generate_private_key through the import table."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id in f.shadowed:
        return None
    base = f.imports.get(node.id)
    if base is None:
        # from M import *: only for a listed symbol, and only if exactly one such import provides it.
        tail = ".".join([node.id, *reversed(parts)])
        found = [f"{m}.{tail}" for m in f.star_modules if f"{m}.{tail}" in SYMBOLS]
        return found[0] if len(found) == 1 else None
    return ".".join([base, *reversed(parts)])


def _literal_strings(node: ast.AST | None) -> list[str] | None:
    """A string literal, or a list/tuple/set of them. None when anything else is involved."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        values = []
        for el in node.elts:
            if not (isinstance(el, ast.Constant) and isinstance(el.value, str)):
                return None
            values.append(el.value)
        return values
    return None


def _receiver_class(node: ast.expr, f: _File) -> str | None:
    """The class of a receiver built in place, Cls(...).method(), or assigned once, x = Cls()."""
    if isinstance(node, ast.Call):
        return _qualified(node.func, f)
    if isinstance(node, ast.Name):
        return f.instances.get(node.id)
    return None


def _visit_call(call: ast.Call, f: _File, handled: set[int]) -> None:
    name = _qualified(call.func, f)
    if name is None:
        if isinstance(call.func, ast.Attribute):
            _visit_method(call, call.func, f)
        return
    handled.add(id(call.func))
    if name in JWT_FUNCTIONS:
        _visit_jwt(call, name, f)
        return
    if name in HTTPS_CLIENTS:
        f.https_calls.append((call, name))
        return
    rule = SYMBOLS.get(name)
    if rule is not None:
        attrs: dict[str, Any] = {}
        if rule.rule_id == "py-rsa-keygen":
            for kw in call.keywords:
                if (
                    kw.arg in {"key_size", "bits"}
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, int)
                ):
                    attrs["key_size"] = kw.value.value
        if rule.rule_id == "py-ec-keygen" and call.args:
            curve = _qualified(call.args[0].func if isinstance(call.args[0], ast.Call) else call.args[0], f)
            if curve:
                attrs["curve"] = curve.rsplit(".", 1)[-1]
        if rule.rule_id == "py-rsa-pkcs1v15" and id(call) in f.padding_use:
            purpose = f.padding_use[id(call)]
            rule = Rule(purpose, "RSA-PKCS1v15", SIGN if purpose == "py-rsa-sign" else ENC, rule.operation)
        f.emit(call, rule, name, "CONFIRMED_CALL", "AST_CALL", "HIGH", None, attrs)
        return
    top = name.split(".", 1)[0]
    if top in PQ_PACKAGES:
        f.emit(call, Rule("py-pq-library", PQ_PACKAGES[top], UNKNOWN, name.rsplit(".", 1)[-1]), name,
               "CONFIRMED_CALL", "AST_CALL", "HIGH")  # fmt: skip


def _visit_method(call: ast.Call, func: ast.Attribute, f: _File) -> None:
    """Calls on a receiver whose type is not known. Each case below is matched by something
    other than the method name alone: a resolved argument, a resolved receiver, or a name
    specific to one library in a file that imports it."""
    method = func.attr
    receiver = func.value.id if isinstance(func.value, ast.Name) else None
    unresolved = "The receiver is not resolved; {} is matched by name in a file that imports {}."
    if method == "set_ecdh_curve" and "ssl" in f.top_levels:
        curves = _literal_strings(call.args[0]) if call.args else None
        if curves and len(curves) == 1:
            hybrid = any(m in curves[0] for m in HYBRID_GROUP_MARKERS)
            f.emit(
                call,
                Rule("py-tls-ecdh-curve", f"TLS key exchange curve: {curves[0]}", TLS, "key-exchange-group-selection"),
                "ssl.SSLContext.set_ecdh_curve", "HEURISTIC_METHOD_CALL", "AST_METHOD_CALL", "MEDIUM",
                [unresolved.format("set_ecdh_curve", "ssl")], {"curve": curves[0], "hybrid_listed": hybrid},
            )  # fmt: skip
    elif method == "set_ciphers" and "ssl" in f.top_levels:
        spec = _literal_strings(call.args[0]) if call.args else None
        if spec and len(spec) == 1:
            # Entries are separated by ":", "," or spaces; "!x" and "-x" remove x; words inside an
            # entry are joined by "+" (and, in suite names, "-").
            entries = [e for e in re.split(r"[:,\s]+", spec[0]) if e and e[0] not in "!-"]
            words = {w for e in entries for w in re.split(r"[+\-]", e.lstrip("+"))}
            named = sorted(words & set(_KEX_WORDS))
            f.emit(
                call, Rule("py-tls-ciphers", f"TLS 1.2 cipher string: {spec[0]}", TLS, "cipher-suite-selection"),
                "ssl.SSLContext.set_ciphers", "HEURISTIC_METHOD_CALL", "AST_METHOD_CALL", "MEDIUM",
                [unresolved.format("set_ciphers", "ssl"),
                 "A cipher string affects TLS 1.2 and older only; TLS 1.3 key exchange is not set here."],
                {"cipher_string": spec[0], "classical_kex_named": named},
            )  # fmt: skip
    elif method == "generate_key" and call.args:
        key_type = _qualified(call.args[0], f)
        rule = PYOPENSSL_KEY_TYPES.get(key_type or "")
        if rule is not None:
            attrs: dict[str, Any] = {}
            if len(call.args) > 1 and isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, int):
                attrs["key_size"] = call.args[1].value
            f.emit(call, rule, "OpenSSL.crypto.PKey.generate_key", "CONFIRMED_CALL", "AST_METHOD_CALL", "HIGH",
                   [f"The key type is the pyOpenSSL constant {key_type}."], attrs)  # fmt: skip
    elif method in JWT_CLASS_METHODS and _receiver_class(func.value, f) in JWT_CLASSES:
        cls = _receiver_class(func.value, f) or ""
        _visit_jwt(call, f"{cls}.{method}", f)
    elif method in {"connect", "auth_publickey"} and receiver and f.instances.get(receiver) in SSH_CLIENTS:
        cls = f.instances[receiver]
        if method == "connect":
            keyed = [k.arg for k in call.keywords if k.arg in {"key_filename", "pkey"} and not _is_none(k.value)]
        else:  # Transport.auth_publickey(username, key) always uses a key
            keyed = ["key"] if cls in SSH_TRANSPORTS else []
        if keyed:
            f.emit(
                call,
                Rule("py-ssh-publickey-auth", "SSH public-key authentication (algorithm set by the key)", SIGN,
                     "authenticate"),
                f"{cls}.{method}", "CONFIRMED_CALL", "AST_METHOD_CALL", "HIGH",
                [f"{receiver} is assigned once in this file from {cls}()."], {"key_argument": keyed[0]},
            )  # fmt: skip


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _plain_http(call: ast.Call) -> bool:
    """requests.get("http://...") and the like: a literal URL that does not use TLS."""
    url: ast.expr | None = None
    for kw in call.keywords:
        if kw.arg == "url":
            url = kw.value
    if url is None and call.args:
        url = call.args[1] if call.func and _attr(call.func) == "request" and len(call.args) > 1 else call.args[0]
    return isinstance(url, ast.Constant) and isinstance(url.value, str) and url.value.startswith("http://")


def _attr(node: ast.expr) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _emit_https(f: _File) -> None:
    """One finding per file for requests/urllib3: they all use the same OpenSSL defaults, so a
    finding per call would repeat the same unanswerable question."""
    calls = [(c, n) for c, n in f.https_calls if not _plain_http(c)]
    if not calls:
        return
    first, name = calls[0]
    library = HTTPS_CLIENTS[name]
    f.emit(
        first,
        Rule("py-tls-context", f"TLS key exchange (OpenSSL default groups, through {library} and urllib3)", TLS,
             "https-client"),
        name, "CONFIRMED_CALL", "AST_CALL", "MEDIUM",
        [f"{library} creates its TLS context inside urllib3 with Python's ssl defaults; the source does not "
         "show the key exchange groups.",
         "Reported once per file, at the first call; the other calls share the same configuration."],
        {"https_client": library, "calls_in_file": len(calls),
         "other_call_lines": sorted({c.lineno for c, _ in calls[1:]})[:20]},
    )  # fmt: skip


def _visit_jwt(call: ast.Call, name: str, f: _File) -> None:
    value: ast.AST | None = None
    for kw in call.keywords:
        if kw.arg in {"algorithm", "algorithms"}:
            value = kw.value
    if value is None and name.endswith("encode") and len(call.args) >= 3:
        value = call.args[2]
    names = _literal_strings(value)
    where = "The algorithm name is a literal in this call; the signing happens inside the library."
    attrs: dict[str, Any] = {}
    if names is None and isinstance(value, ast.Name) and value.id in f.constants:
        names, line = f.constants[value.id]
        where = (f"The algorithm name comes from the module constant {value.id} (line {line}), assigned once; "
                 "the signing happens inside the library.")  # fmt: skip
        attrs = {"algorithm_constant": value.id, "algorithm_constant_line": line}
    if names is None:
        return  # no literal algorithm: nothing can be stated
    for alg in names:
        rule = JWT_ALGORITHMS.get(alg)
        if rule is not None:
            f.emit(call, Rule(rule.rule_id, f"{rule.algorithm} ({alg})", rule.purpose, rule.operation), name,
                   "CONFIRMED_CALL", "AST_CALL", "HIGH", [where], {"jwt_algorithm": alg, **attrs})  # fmt: skip


_TEST_DIRS = frozenset({"test", "tests"})


def is_test_path(rel: str) -> bool:
    """Test code by pytest's and unittest's conventions: the file name, or a test or tests folder."""
    p = PurePosixPath(rel)
    name = p.name
    if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
        return True
    return any(part in _TEST_DIRS for part in p.parts[:-1])


def analyze_source(rel: str, src: str) -> tuple[list[dict[str, Any]], str | None]:
    """Findings for one file, and a parse error message if the file does not parse."""
    f = _File(rel=rel, lines=src.splitlines())
    f.in_test = is_test_path(rel)
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError as exc:
        return [], f"line {exc.lineno or 0}: {exc.msg}"
    except (ValueError, RecursionError, MemoryError) as exc:
        return [], f"not analysed: {type(exc).__name__}"
    try:
        _collect_bindings(tree, f)
        handled: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                _visit_call(node, f, handled)
        f.https_calls.sort(key=lambda cn: (cn[0].lineno, cn[0].col_offset))
        _emit_https(f)
    except RecursionError:
        return [], "not analysed: nesting too deep"
    for top, line in sorted(f.top_levels.items(), key=lambda kv: kv[1]):
        same = {"Crypto", "Cryptodome"} if top in {"Crypto", "Cryptodome"} else {top}  # one library, two names
        if same & f.hit:
            continue
        f.out.append(
            {
                "language": "python", "rule_id": "py-import-only", "file_path": rel, "start_line": line,
                "end_line": line, "start_column": 1, "algorithm": WATCHED[top], "cryptographic_purpose": UNKNOWN,
                "library": top, "symbol": top, "operation": "", "detection_kind": "IMPORT_ONLY",
                "evidence_type": "AST_IMPORT", "snippet": f.snippet(line, line), "confidence": "LOW",
                "attributes": {},
                "assumptions": ["Package is imported but no supported cryptographic operation was detected in this file."],
                "in_test_file": f.in_test,
            }
        )  # fmt: skip
    f.out.sort(key=lambda r: (r["start_line"], r["start_column"], r["rule_id"]))
    return f.out, None


def run_python_analyzer(root: Path, *, max_file_size: int, max_files: int) -> dict[str, Any]:
    """Walk ``root`` and analyse every .py file. Same output shape as the Go analyzer."""
    result = walk_and_analyze(
        root,
        suffix=".py",
        ignored_dirs=IGNORED_DIRS,
        analyze=analyze_source,
        max_file_size=max_file_size,
        max_files=max_files,
        is_ignored_dir=lambda d: (d / "pyvenv.cfg").is_file(),  # a virtual environment under any name
    )
    return {
        "language": "python",
        "analyzer": ANALYZER_NAME,
        "analyzer_version": ANALYZER_VERSION,
        "analyzer_runtime": f"python{platform.python_version()}",
        **result,
    }
