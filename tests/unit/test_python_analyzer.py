"""The Python analyzer: what it reports, and above all what it must not."""

import os

import pytest
from kyberlift.scanner import scan_path
from kyberlift.scanner.python_analyzer import analyze_source, run_python_analyzer

ASYM = "from cryptography.hazmat.primitives.asymmetric import "


def rules(src: str) -> list[str]:
    found, error = analyze_source("x.py", src)
    assert error is None, error
    return [f["rule_id"] for f in found]


@pytest.mark.parametrize(
    ("src", "want"),
    [
        (ASYM + "rsa\nk = rsa.generate_private_key(65537, 2048)\n", ["py-rsa-keygen"]),
        (ASYM + "rsa as r\nk = r.generate_private_key(65537, 2048)\n", ["py-rsa-keygen"]),
        ("import cryptography.hazmat.primitives.asymmetric.ec as e\nk = e.generate_private_key(e.SECP256R1())\n", ["py-ec-keygen"]),
        ("import cryptography.hazmat.primitives.asymmetric.dh\n"
         "p = cryptography.hazmat.primitives.asymmetric.dh.generate_parameters(2, 2048)\n", ["py-dh"]),
        ("from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nk = X25519PrivateKey.generate()\n", ["py-x25519"]),
        ("from Cryptodome.PublicKey import RSA\nk = RSA.generate(2048)\n", ["py-rsa-keygen"]),
        ("import jwt\nt = jwt.encode({}, 'k', 'PS256')\n", ["py-jwt-sign"]),
        ("import jwt\nt = jwt.decode('t', 'k', algorithms=('ES256', 'HS256'))\n", ["py-jwt-sign"]),
        ("import oqs\nk = oqs.Signature('ML-DSA-65')\n", ["py-pq-library"]),
        ("def f():\n    import ssl\n    return ssl.create_default_context()\n", ["py-tls-context"]),
    ],
)  # fmt: skip
def test_names_are_resolved_through_the_imports(src, want):
    assert rules(src) == want


@pytest.mark.parametrize(
    "src",
    [
        # Nothing imported: the same names in local code mean nothing.
        "def generate_private_key(): pass\nk = generate_private_key()\n",
        "class rsa:\n    @staticmethod\n    def generate_private_key(): pass\nk = rsa.generate_private_key()\n",
        # A relative import is the project's own module, whatever it is called.
        "from . import rsa\nk = rsa.generate_private_key()\n",
        "from .crypto import jwt\nt = jwt.encode({}, 'k', algorithm='RS256')\n",
        # An unrelated package with a familiar tail.
        "from mylib.asymmetric import rsa\nk = rsa.generate_private_key()\n",
        # Symmetric algorithms and hashes.
        "import hashlib, hmac\nt = hmac.new(b'k', b'd', hashlib.sha256)\n",
        # set_ecdh_curve on something in a file that does not import ssl.
        "class C:\n    def set_ecdh_curve(self, n): pass\nC().set_ecdh_curve('prime256v1')\n",
    ],
)
def test_lookalikes_are_not_reported(src):
    assert rules(src) == []


@pytest.mark.parametrize(
    "src",
    [
        ASYM + "rsa\nrsa = object()\nk = rsa.generate_private_key()\n",  # reassigned
        ASYM + "rsa\ndef f(rsa):\n    return rsa.generate_private_key()\n",  # parameter of the same name
        ASYM + "rsa\nfor rsa in []:\n    rsa.generate_private_key()\n",  # loop variable
        ASYM + "rsa\nclass rsa: pass\nk = rsa.generate_private_key()\n",  # class of the same name
        "try:\n    from a import jwt\nexcept ImportError:\n    import jwt\nt = jwt.encode({}, 'k', algorithm='RS256')\n",
    ],
)
def test_a_name_the_file_binds_itself_is_never_resolved(src):
    """Conservative on purpose: a miss is acceptable, a finding on the project's own object is not."""
    assert [r for r in rules(src) if r != "py-import-only"] == []


def test_jwt_reports_only_literal_public_key_algorithms():
    assert rules("import jwt\nt = jwt.encode({}, 'k', algorithm='HS256')\n") == ["py-import-only"]
    assert rules("import jwt\nt = jwt.encode({}, 'k', algorithm=ALG)\n") == ["py-import-only"]
    found, _ = analyze_source("x.py", "import jwt\nt = jwt.decode('t', 'k', algorithms=['RS256', 'EdDSA'])\n")
    assert [(f["algorithm"], f["attributes"]["jwt_algorithm"]) for f in found] == [
        ("RSA-PKCS1v15 (RS256)", "RS256"),
        ("Ed25519 (EdDSA)", "EdDSA"),
    ]


def test_evidence_location_and_attributes():
    src = (
        ASYM
        + "ec, rsa\n\n\ndef f():\n    a = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n    b = ec.generate_private_key(ec.SECP384R1())\n"
    )
    found, _ = analyze_source("pkg/test_keys.py", src)
    a, b = found
    assert (a["start_line"], a["start_column"], a["attributes"]) == (5, 9, {"key_size": 3072})
    assert a["symbol"] == "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"
    assert a["library"] == "cryptography" and a["detection_kind"] == "CONFIRMED_CALL" and a["confidence"] == "HIGH"
    assert "generate_private_key(public_exponent" in a["snippet"] and a["in_test_file"] is True
    assert b["attributes"] == {"curve": "SECP384R1"}


def test_the_pinned_curve_is_a_heuristic_and_says_so():
    found, _ = analyze_source("x.py", "import ssl\nctx = make()\nctx.set_ecdh_curve('prime256v1')\n")
    (f,) = found
    assert f["rule_id"] == "py-tls-ecdh-curve" and f["confidence"] == "MEDIUM"
    assert f["detection_kind"] == "HEURISTIC_METHOD_CALL" and f["attributes"] == {
        "curve": "prime256v1",
        "hybrid_listed": False,
    }
    assert "not resolved" in f["assumptions"][0]
    (h,) = analyze_source("x.py", "import ssl\nctx = make()\nctx.set_ecdh_curve('X25519MLKEM768')\n")[0]
    assert h["attributes"]["hybrid_listed"] is True
    # A curve that is not a literal says nothing.
    assert rules("import ssl\nctx = make()\nctx.set_ecdh_curve(name)\n") == ["py-import-only"]


def test_an_import_with_no_operation_is_a_note_not_a_finding():
    found, _ = analyze_source("x.py", "from cryptography.fernet import Fernet\nf = Fernet(b'k')\n")
    (note,) = found
    assert (
        note["rule_id"] == "py-import-only" and note["detection_kind"] == "IMPORT_ONLY" and note["confidence"] == "LOW"
    )


@pytest.mark.parametrize(
    "src",
    ["def f(:\n", "print 'python 2'\n", "x = (" * 5000, "\x00", "import jwt\n" + "(" * 300 + ")" * 300 + "\n"],
)
def test_source_that_does_not_parse_is_reported_and_never_raises(src):
    found, error = analyze_source("x.py", src)
    assert found == [] or error is None
    assert error is None or isinstance(error, str)


def test_the_file_is_never_imported_or_executed(tmp_path):
    marker = tmp_path / "executed"
    (tmp_path / "evil.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\nimport os; os.system('touch {marker}')\n"
        "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
    )
    raw = run_python_analyzer(tmp_path, max_file_size=1_000_000, max_files=10)
    assert [f["rule_id"] for f in raw["findings"]] == ["py-rsa-keygen"]
    assert not marker.exists()


def test_the_walk_skips_environments_symlinks_large_and_binary_files(tmp_path):
    crypto = "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "keys.py").write_text(crypto)
    for d in [".venv/lib", "node_modules/x", "env/lib/site-packages/pkg", "myenv", "__pycache__"]:
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "keys.py").write_text(crypto)
    (tmp_path / "myenv" / "pyvenv.cfg").write_text("home = /usr\n")  # a virtual environment under any name
    (tmp_path / "big.py").write_text(crypto + "#" * 5000)
    (tmp_path / "latin1.py").write_bytes(b"# \xe9\n" + crypto.encode())
    outside = tmp_path.parent / f"outside-{os.getpid()}.py"
    outside.write_text(crypto)
    try:
        (tmp_path / "link.py").symlink_to(outside)
        raw = run_python_analyzer(tmp_path, max_file_size=1000, max_files=100)
    finally:
        outside.unlink()
    assert [f["file_path"] for f in raw["findings"]] == ["app/keys.py"] and raw["files_scanned"] == 1
    reasons = {s["path"]: s["reason"] for s in raw["skipped_files"]}
    assert reasons["link.py"] == "symlink not followed" and reasons["latin1.py"] == "not UTF-8 text"
    assert reasons["big.py"].startswith("file larger than limit")
    assert {s["path"] for s in raw["skipped_dirs"]} == {".venv", "node_modules", "env", "myenv", "__pycache__"}


def test_the_file_limit_truncates_instead_of_running_on(tmp_path):
    for i in range(5):
        (tmp_path / f"m{i}.py").write_text("x = 1\n")
    raw = run_python_analyzer(tmp_path, max_file_size=1000, max_files=3)
    assert raw["truncated"] is True and raw["files_scanned"] == 3


def test_a_repository_with_both_languages_gets_both(tmp_path):
    (tmp_path / "go.mod").write_text("module example.test/mixed\n\ngo 1.24\n")
    (tmp_path / "main.go").write_text(
        'package main\n\nimport "crypto/rsa"\n\nfunc f() { rsa.GenerateKey(nil, 2048) }\n'
    )
    (tmp_path / "tool.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")
    (tmp_path / "broken.py").write_text("def f(:\n")
    result = scan_path(tmp_path)
    assert {(f.language, f.source_evidence.rule_id) for f in result.findings} == {
        ("go", "go-rsa-keygen"),
        ("python", "py-rsa-keygen"),
    }
    assert [a.language for a in result.analyzers] == ["go", "python", "java"] and result.stats.files_scanned == 3
    assert [(p.file_path) for p in result.parse_errors] == ["broken.py"]
    py = next(f for f in result.findings if f.language == "python")
    assert "no migration recipe for Python" in py.recommended_next_step
    # Findings are stable across scans.
    assert {f.fingerprint for f in scan_path(tmp_path).findings} == {f.fingerprint for f in result.findings}


def test_python_findings_go_to_expert_review_never_to_a_recipe(tmp_path):
    from kyberlift.migration_planner import build_plan

    (tmp_path / "srv.py").write_text(
        "import ssl\nctx = ssl.create_default_context()\nctx.set_ecdh_curve('prime256v1')\n"
    )
    plan = build_plan(scan_path(tmp_path))
    assert plan.items == [] and len(plan.expert_review) == 2


# ---- second round ----


@pytest.mark.parametrize(
    ("src", "want"),
    [
        (ASYM + "ec\nnew_key = ec.generate_private_key\nk = new_key(ec.SECP256R1())\n", ["py-ec-keygen"]),
        ("from Crypto.PublicKey.RSA import *\nk = generate(2048)\n", ["py-rsa-keygen"]),
        (
            "try:\n    from Cryptodome.PublicKey import RSA\nexcept ImportError:\n    from Crypto.PublicKey import RSA\n"
            "k = RSA.generate(2048)\n",
            ["py-rsa-keygen"],
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "def f(k, d, h):\n    return k.sign(d, padding.PKCS1v15(), h)\n",
            ["py-rsa-sign"],
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "def f(k, d):\n    return k.decrypt(d, padding.PKCS1v15())\n",
            ["py-rsa-encrypt"],
        ),
        ("from OpenSSL import crypto\nk = crypto.PKey()\nk.generate_key(crypto.TYPE_RSA, 2048)\n", ["py-rsa-keygen"]),
        ("import ssl\nctx = make()\nctx.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256')\n", ["py-tls-ciphers"]),
        (
            "import paramiko\nclient = paramiko.SSHClient()\nclient.connect('h', key_filename='/k')\n",
            ["py-ssh-publickey-auth"],
        ),
    ],
)
def test_second_round_patterns_are_found(src, want):
    assert rules(src) == want


@pytest.mark.parametrize(
    "src",
    [
        # An alias assigned twice is not an alias.
        ASYM + "ec\nnew_key = ec.generate_private_key\nnew_key = make\nk = new_key()\n",
        # An alias of something that is not a listed symbol.
        "import os\nrun = os.system\nrun('x')\n",
        # Two star imports that both provide the name: ambiguous.
        "from Crypto.PublicKey.RSA import *\nfrom Cryptodome.PublicKey.RSA import *\nk = generate(2048)\n",
        # A star import of a module with no listed symbol of that name.
        "from mylib import *\nk = generate(2048)\n",
        # The PKCS#1 v1.5 padding is still ambiguous when it is not passed straight to a call that says.
        # (reported under its own, less specific rule: see the next test)
        # generate_key on something else.
        "class K:\n    def generate_key(self, t, n): pass\nK().generate_key(1, 2048)\n",
        # set_ciphers in a file that does not import ssl.
        "class C:\n    def set_ciphers(self, s): pass\nC().set_ciphers('ECDHE-RSA-AES128-GCM-SHA256')\n",
        # connect without a key argument, or on an object that is not an SSHClient.
        "import paramiko\nclient = paramiko.SSHClient()\nclient.connect('h', password='p')\n",
        "import paramiko\nimport socket\ns = socket.socket()\ns.connect(('h', 22), key_filename='/k')\n",
        # An SSHClient assigned twice.
        "import paramiko\nc = paramiko.SSHClient()\nc = other()\nc.connect('h', key_filename='/k')\n",
    ],
)
def test_second_round_lookalikes_stay_unreported(src):
    assert [r for r in rules(src) if r != "py-import-only"] == []


def test_padding_not_passed_to_a_telling_call_keeps_its_less_specific_rule():
    src = "from cryptography.hazmat.primitives.asymmetric import padding\np = padding.PKCS1v15()\n"
    assert rules(src) == ["py-rsa-pkcs1v15"]


def test_cipher_string_records_which_key_exchanges_it_names():
    (f,) = analyze_source("x.py", "import ssl\nc = make()\nc.set_ciphers('ECDHE+AESGCM:!kRSA:DHE-RSA-AES256-SHA')\n")[0]
    assert f["attributes"]["classical_kex_named"] == ["DHE", "ECDHE", "RSA"]
    assert "TLS 1.3" in f["assumptions"][1] and f["confidence"] == "MEDIUM"


# ---- Found in the real-world trial (docs/real-world-trial.md) ----


@pytest.mark.parametrize(
    ("src", "want"),
    [
        # pyOpenSSL contexts: mitmproxy, Synapse and Certbot set up TLS this way.
        ("from OpenSSL import SSL\nctx = SSL.Context(SSL.TLS_METHOD)\n", ["py-pyopenssl-context"]),
        ("import OpenSSL.SSL\nctx = OpenSSL.SSL.Context(OpenSSL.SSL.SSLv23_METHOD)\n", ["py-pyopenssl-context"]),
        # Keys loaded from files: the algorithm is in the key data, not in the call.
        ("from cryptography.hazmat.primitives import serialization\n"
         "k = serialization.load_pem_private_key(data, password=None)\n", ["py-key-load"]),
        ("from cryptography.hazmat.primitives.serialization import load_ssh_public_key\n"
         "k = load_ssh_public_key(data)\n", ["py-key-load"]),
        ("from OpenSSL import crypto\nk = crypto.load_privatekey(crypto.FILETYPE_PEM, pem)\n", ["py-key-load"]),
    ],
)  # fmt: skip
def test_trial_misses_are_reported(src, want):
    assert rules(src) == want


@pytest.mark.parametrize(
    ("src", "rule"),
    [
        # Something else called Context, or a loader of the same name from another library.
        ("class SSL:\n    @staticmethod\n    def Context(m): pass\nSSL.Context(1)\n", None),
        ("from mylib import load_pem_private_key\nk = load_pem_private_key(data)\n", None),
    ],
)
def test_trial_lookalikes_stay_unreported(src, rule):
    assert [r for r in rules(src) if r != "py-import-only"] == ([rule] if rule else [])


@pytest.mark.parametrize(
    ("rel", "in_test"),
    [
        ("tests/agent.py", True),  # paramiko's test helpers
        ("src/pkg/test/helpers.py", True),
        ("acme/src/acme/_internal/tests/jws_test.py", True),
        ("test_crypto.py", True),
        ("conftest.py", True),
        ("paramiko/util.py", False),
        ("latest/attestation.py", False),  # "test" inside a word is not a test folder
        ("contest/x.py", False),
    ],
)
def test_files_in_test_folders_are_test_code(rel, in_test):
    (f,) = analyze_source(rel, "import ssl\nc = ssl.create_default_context()\n")[0]
    assert f["in_test_file"] is in_test


def test_a_folder_only_the_go_analyzer_skips_is_not_reported_as_unread(tmp_path):
    # Go ignores directories that start with "_"; Python packages such as Certbot's _internal are code.
    pkg = tmp_path / "pkg" / "_internal"
    pkg.mkdir(parents=True)
    (pkg / "keys.py").write_text(ASYM + "rsa\nk = rsa.generate_private_key(65537, 2048)\n")
    (tmp_path / "node_modules").mkdir()
    result = scan_path(tmp_path)
    assert [f.file_path for f in result.findings] == ["pkg/_internal/keys.py"]
    reasons = {s.path: s.reason for s in result.skipped_dirs}
    assert "Go analyzer only; other languages were scanned there" in reasons["pkg/_internal"]
    assert reasons["node_modules"] == "ignored directory"  # skipped by every analyzer


# ---- detection-improvement phase: JWT constants, PyJWT classes, paramiko Transport, HTTPS clients ----


@pytest.mark.parametrize(
    ("src", "want"),
    [
        ('import jwt\nALG = "RS512"\ndef f(c, k):\n    return jwt.encode(c, k, algorithm=ALG)\n', ["py-jwt-sign"]),
        (
            'import jwt\nOK = ("ES256", "EdDSA")\ndef f(t, k):\n    return jwt.decode(t, k, algorithms=OK)\n',
            ["py-jwt-sign", "py-jwt-sign"],
        ),
        ('import jwt\nALG: str = "PS256"\ndef f(c, k):\n    return jwt.encode(c, k, ALG)\n', ["py-jwt-sign"]),
        ('from jwt import PyJWT\ndef f(c, k):\n    return PyJWT().encode(c, k, algorithm="PS256")\n', ["py-jwt-sign"]),
        (
            'import jwt\nj = jwt.PyJWS()\ndef f(t, k):\n    return j.decode(t, k, algorithms=["RS256"])\n',
            ["py-jwt-sign"],
        ),
        (
            "import paramiko\ndef f(sock, key):\n    t = paramiko.Transport(sock)\n"
            '    t.connect(username="u", pkey=key)\n',
            ["py-ssh-publickey-auth"],
        ),
        (
            'import paramiko\ndef f(sock, key):\n    t = paramiko.Transport(sock)\n    t.start_client()\n    t.auth_publickey("u", key)\n',
            ["py-ssh-publickey-auth"],
        ),
        ("import requests\ndef f(url):\n    return requests.get(url, timeout=10)\n", ["py-tls-context"]),
        ("import urllib3\nhttp = urllib3.PoolManager()\n", ["py-tls-context"]),
    ],
)
def test_detection_phase_patterns_are_found(src, want):
    assert rules(src) == want


@pytest.mark.parametrize(
    "src",
    [
        'import jwt\nALG = "HS256"\ndef f(c, k):\n    return jwt.encode(c, k, algorithm=ALG)\n',
        'import jwt\nALG = "RS256"\nALG = "HS256"\ndef f(c, k):\n    return jwt.encode(c, k, algorithm=ALG)\n',
        'import jwt\nALG = "RS256"\ndef f(c, k, ALG):\n    return jwt.encode(c, k, algorithm=ALG)\n',
        'import jwt\ndef f(c, k):\n    ALG = "RS256"\n    return jwt.encode(c, k, algorithm=ALG)\n',
        'import jwt\nfrom other import Codec\ndef f(c, k):\n    return Codec().encode(c, k, algorithm="PS256")\n',
        'from jwt import PyJWT\ndef f(c, k):\n    return PyJWT().encode(c, k, algorithm="HS256")\n',
        'import paramiko\ndef f(sock):\n    t = paramiko.Transport(sock)\n    t.connect(username="u", password="p")\n',
        'import paramiko\ndef f(sock):\n    t = paramiko.Transport(sock)\n    t.connect(username="u", pkey=None)\n',
        'import paramiko\nfrom db import Pool\ndef f(key):\n    p = Pool()\n    p.connect(pkey=key)\n    p.auth_publickey("u", key)\n',
        'import requests\ndef f():\n    return requests.get("http://localhost:8080/health")\n',
        "def get(url):\n    return url\nrequests = None\ndef f(url):\n    return get(url)\n",
    ],
)
def test_detection_phase_lookalikes_stay_unreported(src):
    assert [r for r in rules(src) if r != "py-import-only"] == []


def test_https_clients_are_reported_once_per_file_with_the_other_calls_listed():
    src = (
        "import requests\n"
        "def a(u):\n    return requests.get(u)\n"
        "def b(u):\n    return requests.post(u)\n"
        "def c():\n    return requests.get('http://plain.example')\n"
        "s = requests.Session()\n"
    )
    found, _ = analyze_source("app.py", src)
    tls = [f for f in found if f["rule_id"] == "py-tls-context"]
    assert len(tls) == 1
    assert tls[0]["start_line"] == 3
    assert tls[0]["attributes"]["calls_in_file"] == 3
    assert tls[0]["attributes"]["other_call_lines"] == [5, 8]
    assert tls[0]["confidence"] == "MEDIUM"


def test_a_jwt_algorithm_from_a_constant_names_the_constant():
    found, _ = analyze_source(
        "t.py", 'import jwt\nALG = "ES384"\ndef f(c, k):\n    return jwt.encode(c, k, algorithm=ALG)\n'
    )
    (jwt_finding,) = found
    assert jwt_finding["attributes"]["algorithm_constant"] == "ALG"
    assert jwt_finding["attributes"]["algorithm_constant_line"] == 2
    assert "module constant ALG" in jwt_finding["assumptions"][0]
