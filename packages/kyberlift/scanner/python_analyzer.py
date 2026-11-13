"""Detection-only analyzer for Python source.

It parses files with the standard library ``ast`` module and never imports or
runs them. A finding is produced only for a name that resolves, through the
file's own import statements, to a documented symbol of a known library. A
name that the file also binds itself (assignment, parameter, ``def``, ``class``)
is treated as shadowed and is not resolved, so local code that happens to share
a name with a cryptography API is not reported.

There are no migration recipes for Python: every finding goes to expert review.

Known limits, by design: no type inference (a method called on a key object
is not resolved, apart from one method name that is unique to ``ssl``), no
tracking across files, no evaluation of non-literal arguments, and files are
parsed with the Python that runs Kyberlift, so syntax newer than that
interpreter is reported as a parse error rather than guessed at.
"""

from __future__ import annotations

import ast
import os
import platform
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ANALYZER_NAME = "kyberlift-python-analyzer"
ANALYZER_VERSION = "0.1.0"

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

# OpenSSL names of classical elliptic-curve groups accepted by SSLContext.set_ecdh_curve.
HYBRID_GROUP_MARKERS = ("mlkem", "MLKEM", "kyber", "Kyber")


@dataclass
class _File:
    rel: str
    lines: list[str]
    imports: dict[str, str] = field(default_factory=dict)  # local name -> qualified name
    shadowed: set[str] = field(default_factory=set)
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


def _collect_bindings(tree: ast.AST, f: _File) -> None:
    """Import table, and every name the file binds some other way (those are never resolved)."""

    def bind(local: str, target: str) -> None:
        if f.imports.get(local, target) != target:
            f.shadowed.add(local)  # imported twice from different places: ambiguous
        f.imports[local] = target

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
                if a.name != "*":
                    bind(a.asname or a.name, f"{node.module}.{a.name}")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store | ast.Del):
            f.shadowed.add(node.id)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            f.shadowed.add(node.name)
        elif isinstance(node, ast.arg):
            f.shadowed.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            f.shadowed.add(node.name)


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
        return None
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


def _visit_call(call: ast.Call, f: _File, handled: set[int]) -> None:
    name = _qualified(call.func, f)
    if name is None:
        # One method name is specific enough to match without knowing the receiver's type.
        if isinstance(call.func, ast.Attribute) and call.func.attr == "set_ecdh_curve" and "ssl" in f.top_levels:
            curves = _literal_strings(call.args[0]) if call.args else None
            if curves and len(curves) == 1:
                hybrid = any(m in curves[0] for m in HYBRID_GROUP_MARKERS)
                f.emit(
                    call,
                    Rule("py-tls-ecdh-curve", f"TLS key exchange curve: {curves[0]}", TLS, "key-exchange-group-selection"),
                    "ssl.SSLContext.set_ecdh_curve", "HEURISTIC_METHOD_CALL", "AST_METHOD_CALL", "MEDIUM",
                    ["The receiver is not resolved; set_ecdh_curve is matched by name in a file that imports ssl."],
                    {"curve": curves[0], "hybrid_listed": hybrid},
                )  # fmt: skip
        return
    handled.add(id(call.func))
    if name in JWT_FUNCTIONS:
        _visit_jwt(call, name, f)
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
        f.emit(call, rule, name, "CONFIRMED_CALL", "AST_CALL", "HIGH", None, attrs)
        return
    top = name.split(".", 1)[0]
    if top in PQ_PACKAGES:
        f.emit(call, Rule("py-pq-library", PQ_PACKAGES[top], UNKNOWN, name.rsplit(".", 1)[-1]), name,
               "CONFIRMED_CALL", "AST_CALL", "HIGH")  # fmt: skip


def _visit_jwt(call: ast.Call, name: str, f: _File) -> None:
    value: ast.AST | None = None
    for kw in call.keywords:
        if kw.arg in {"algorithm", "algorithms"}:
            value = kw.value
    if value is None and name.endswith("encode") and len(call.args) >= 3:
        value = call.args[2]
    names = _literal_strings(value)
    if names is None:
        return  # no literal algorithm: nothing can be stated
    for alg in names:
        rule = JWT_ALGORITHMS.get(alg)
        if rule is not None:
            f.emit(call, Rule(rule.rule_id, f"{rule.algorithm} ({alg})", rule.purpose, rule.operation), name,
                   "CONFIRMED_CALL", "AST_CALL", "HIGH",
                   ["The algorithm name is a literal in this call; the signing happens inside the library."],
                   {"jwt_algorithm": alg})  # fmt: skip


def analyze_source(rel: str, src: str) -> tuple[list[dict[str, Any]], str | None]:
    """Findings for one file, and a parse error message if the file does not parse."""
    f = _File(rel=rel, lines=src.splitlines())
    name = Path(rel).name
    f.in_test = name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"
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
    except RecursionError:
        return [], "not analysed: nesting too deep"
    for top, line in sorted(f.top_levels.items(), key=lambda kv: kv[1]):
        if top in f.hit:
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
    findings: list[dict[str, Any]] = []
    skipped_files: list[dict[str, str]] = []
    skipped_dirs: list[dict[str, str]] = []
    parse_errors: list[dict[str, str]] = []
    scanned = 0
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        keep = []
        for d in sorted(dirnames):
            rel = (rel_dir / d).as_posix()
            full = Path(dirpath) / d
            if full.is_symlink():
                continue
            if d in IGNORED_DIRS or d.startswith(".") or (full / "pyvenv.cfg").is_file():
                skipped_dirs.append({"path": rel, "reason": "ignored directory"})
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = Path(dirpath) / name
            rel = (rel_dir / name).as_posix()
            try:
                st = full.lstat()
            except OSError as exc:
                skipped_files.append({"path": rel, "reason": f"unreadable: {type(exc).__name__}"})
                continue
            if stat.S_ISLNK(st.st_mode):
                skipped_files.append({"path": rel, "reason": "symlink not followed"})
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped_files.append({"path": rel, "reason": "not a regular file"})
                continue
            if st.st_size > max_file_size:
                skipped_files.append(
                    {"path": rel, "reason": f"file larger than limit ({st.st_size} > {max_file_size} bytes)"}
                )
                continue
            if scanned >= max_files:
                truncated = True
                break
            try:
                src = full.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                skipped_files.append({"path": rel, "reason": "not UTF-8 text"})
                continue
            except OSError as exc:
                skipped_files.append({"path": rel, "reason": f"unreadable: {type(exc).__name__}"})
                continue
            scanned += 1
            found, error = analyze_source(rel, src)
            if error:
                parse_errors.append({"file_path": rel, "message": error})
            findings.extend(found)
        if truncated:
            break
    findings.sort(key=lambda r: (r["file_path"], r["start_line"], r["start_column"], r["rule_id"]))
    return {
        "language": "python",
        "analyzer": ANALYZER_NAME,
        "analyzer_version": ANALYZER_VERSION,
        "analyzer_runtime": f"python{platform.python_version()}",
        "files_scanned": scanned,
        "skipped_files": skipped_files,
        "skipped_dirs": skipped_dirs,
        "parse_errors": parse_errors,
        "truncated": truncated,
        "findings": findings,
    }
