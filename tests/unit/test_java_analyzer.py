"""The Java analyzer: what it reports, and above all what it must not."""

import pytest
from kyberlift.scanner import scan_path
from kyberlift.scanner.java_analyzer import FACTORIES, analyze_source, classify_algorithm, run_java_analyzer, tokenize


def rules(src: str, rel: str = "A.java") -> list[str]:
    return [f["rule_id"] for f in analyze_source(rel, src)[0]]


def cls(imports: str, body: str) -> str:
    return f"package p;\n{imports}\nclass A {{ void f(String dyn) throws Exception {{ {body} }} }}\n"


@pytest.mark.parametrize(
    ("factory", "name", "want"),
    [
        ("java.security.KeyPairGenerator", "RSA", "java-rsa-key"),
        ("java.security.KeyPairGenerator", "EC", "java-ec-key"),
        ("java.security.KeyPairGenerator", "DiffieHellman", "java-dh"),
        ("java.security.KeyPairGenerator", "XDH", "java-xdh"),
        ("java.security.KeyPairGenerator", "ML-KEM-768", "java-pq"),
        ("java.security.KeyFactory", "Ed25519", "java-eddsa"),
        ("java.security.Signature", "SHA256withRSA", "java-rsa-sign"),
        ("java.security.Signature", "SHA256withRSAandMGF1", "java-rsa-sign"),
        ("java.security.Signature", "RSASSA-PSS", "java-rsa-sign"),
        ("java.security.Signature", "SHA384withECDSAinP1363Format", "java-ecdsa-sign"),
        ("java.security.Signature", "SHA256withDSA", "java-dsa-sign"),
        ("java.security.Signature", "ML-DSA-65", "java-pq"),
        ("javax.crypto.Cipher", "RSA/ECB/PKCS1Padding", "java-rsa-encrypt"),
        ("javax.crypto.Cipher", "ECIES", "java-ecies"),
        ("javax.crypto.KeyAgreement", "X25519", "java-key-agreement"),
        ("javax.crypto.KEM", "DHKEM", "java-key-agreement"),
        ("javax.crypto.KEM", "ML-KEM", "java-pq"),
    ],
)
def test_jca_standard_names_map_to_rules(factory, name, want):
    rule = classify_algorithm(factory, name)
    assert rule is not None and rule.rule_id == want and rule.operation == FACTORIES[factory]


@pytest.mark.parametrize(
    ("factory", "name"),
    [
        ("javax.crypto.Cipher", "AES/GCM/NoPadding"),
        ("javax.crypto.Cipher", "ChaCha20-Poly1305"),
        ("javax.crypto.Cipher", "AESWrap"),
        ("java.security.Signature", "HmacSHA256"),  # not a signature algorithm at all
        ("java.security.KeyFactory", "AES"),
        ("java.security.Signature", "SM3withSM2"),  # not in the table: say nothing rather than guess
    ],
)
def test_symmetric_and_unknown_names_are_not_reported(factory, name):
    assert classify_algorithm(factory, name) is None


def calls(src: str) -> list[str]:
    """Rule ids of findings made from a resolved call, leaving out string-literal references."""
    found, error = analyze_source("A.java", src)
    assert error is None, error
    return [f["rule_id"] for f in found if f["detection_kind"] == "CONFIRMED_CALL"]


def test_a_class_is_resolved_only_when_the_imports_settle_it():
    call = 'Signature.getInstance("SHA256withRSA");'
    assert calls(cls("import java.security.Signature;", call)) == ["java-rsa-sign"]
    assert calls(cls("import java.security.*;", call)) == ["java-rsa-sign"]
    assert calls(cls("", "java.security." + call)) == ["java-rsa-sign"]
    # Not imported: it is a class of the file's own package.
    assert calls(cls("", call)) == []
    # Imported from somewhere else.
    assert calls(cls("import com.acme.Signature;", call)) == []
    assert calls(cls("import com.acme.*;", call)) == []
    # Declared in this very file, even with the JCA package wildcard-imported.
    declared = "package p;\nimport java.security.*;\nclass Signature { static Object getInstance(String s) { return null; } }\n"
    assert calls(declared + 'class B { Object f() { return Signature.getInstance("SHA256withRSA"); } }\n') == []
    # Imported twice from different places.
    assert calls(cls("import java.security.Signature;\nimport com.acme.Signature;", call)) == []
    # The algorithm name itself is still reported, as a weaker reference rather than a call.
    (f,) = analyze_source("A.java", cls("import com.acme.Signature;", call))[0]
    assert (f["rule_id"], f["detection_kind"], f["confidence"]) == ("java-rsa-sign", "API_REFERENCE", "MEDIUM")


def test_text_inside_comments_strings_and_text_blocks_is_not_code():
    body = (
        '// Signature.getInstance("SHA256withRSA");\n'
        '/* Signature.getInstance("SHA256withRSA"); */\n'
        'String a = "Signature.getInstance(\\"SHA256withRSA\\")";\n'
        'String b = """\n  Signature.getInstance("SHA256withRSA");\n  """;\n'
        "char c = '\"';\n"
        'Signature.getInstance("SHA256withECDSA");'
    )
    found, error = analyze_source("A.java", cls("import java.security.Signature;", body))
    assert error is None and [f["rule_id"] for f in found] == ["java-ecdsa-sign"]


def test_the_algorithm_is_followed_through_a_constant_but_not_a_reassigned_one():
    imp = "import java.security.Signature;"
    const = (
        "package p;\n"
        + imp
        + '\nclass A { static final String ALG = "SHA256withRSA"; Object f() throws Exception { return Signature.getInstance(ALG); } }'
    )
    (f,) = analyze_source("A.java", const)[0]
    assert f["rule_id"] == "java-rsa-sign" and "String constant" in f["assumptions"][0]
    reassigned = cls(imp, 'String alg = "SHA256withRSA"; alg = dyn; Signature.getInstance(alg);')
    assert rules(reassigned) == ["java-jca-unresolved"]


def test_an_unresolved_name_is_reported_only_for_factories_that_are_always_public_key():
    imports = "import java.security.*;\nimport javax.crypto.*;"
    assert rules(cls(imports, "KeyPairGenerator.getInstance(dyn);")) == ["java-jca-unresolved"]
    assert rules(cls(imports, "KeyAgreement.getInstance(dyn);")) == ["java-jca-unresolved"]
    assert rules(cls(imports, "Cipher.getInstance(dyn);")) == []  # usually AES: reporting it would be noise
    assert rules(cls(imports, "KeyFactory.getInstance(dyn);")) == []
    (f,) = analyze_source("A.java", cls(imports, "Signature.getInstance(dyn);"))[0]
    assert f["confidence"] == "LOW" and f["cryptographic_purpose"] == "UNKNOWN"


def test_evidence_location_snippet_and_test_file_flag():
    src = cls("import java.security.KeyPairGenerator;", '\n    KeyPairGenerator.getInstance(\n        "EC", "BC");\n')
    (f,) = analyze_source("svc/src/test/java/p/ATest.java", src)[0]
    assert (f["start_line"], f["end_line"], f["start_column"]) == (4, 5, 5)
    assert f["symbol"] == "java.security.KeyPairGenerator.getInstance" and f["library"] == "java.security"
    assert '"EC", "BC"' in f["snippet"] and f["in_test_file"] is True and f["attributes"] == {"jca_algorithm": "EC"}
    assert analyze_source("src/main/java/p/A.java", src)[0][0]["in_test_file"] is False


def test_tls_named_groups_are_a_heuristic_and_say_so():
    imp = "import javax.net.ssl.SSLParameters;"
    (f,) = analyze_source(
        "A.java", cls(imp, 'SSLParameters p = make(); p.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});')
    )[0]
    assert f["rule_id"] == "java-tls-named-groups" and f["confidence"] == "MEDIUM"
    assert f["attributes"] == {
        "named_groups": ["X25519MLKEM768", "x25519"],
        "hybrid_listed": True,
        "classical_listed": True,
    }
    assert "not resolved" in f["assumptions"][0]
    assert rules(cls(imp, "make().setNamedGroups(groups);")) == []  # not a literal list
    assert rules(cls("", 'x.setNamedGroups(new String[] {"x25519"});')) == []  # the file does not use javax.net.ssl


def test_jwt_libraries_and_bouncy_castle():
    assert rules(
        cls("import io.jsonwebtoken.*;", "use(SignatureAlgorithm.PS256, SignatureAlgorithm.HS256, Jwts.SIG.EdDSA);")
    ) == [
        "java-jwt-sign",
        "java-jwt-sign",
    ]
    assert rules(
        cls("import com.auth0.jwt.algorithms.Algorithm;", "use(Algorithm.ECDSA384(k), Algorithm.HMAC256(s));")
    ) == ["java-jwt-sign"]
    bc = "import org.bouncycastle.crypto.signers.PSSSigner;\nimport org.bouncycastle.crypto.digests.SHA256Digest;"
    # The digest import has no finding of its own, so it stays an informational note (it comes first: line order).
    assert rules(cls(bc, "Object s = new PSSSigner(e, new SHA256Digest(), 32);")) == [
        "java-import-only",
        "java-rsa-sign",
    ]
    # Naming the class without constructing it is not a use.
    assert rules(cls("import org.bouncycastle.crypto.signers.PSSSigner;", "PSSSigner s = null;")) == [
        "java-import-only"
    ]


@pytest.mark.parametrize(
    "src",
    [
        'class A { String s = "never closed; }',
        "class A { /* never closed ",
        'class A { String s = """\n never closed',
        "\x00\x01",
        "}}}}((((",
        "",
    ],
)
def test_broken_source_never_raises(src):
    toks, _ = tokenize(src)
    found, error = analyze_source("A.java", src)
    assert isinstance(toks, list) and isinstance(found, list) and (error is None or "unterminated" in error)


def test_a_file_cut_off_mid_literal_keeps_what_came_before_and_is_reported():
    src = cls("import java.security.Signature;", 'Signature.getInstance("SHA256withRSA"); String s = "open')
    found, error = analyze_source("A.java", src)
    assert error is not None and "unterminated string" in error
    assert [f["rule_id"] for f in found] == ["java-rsa-sign"] and found[0]["attributes"]["partial_parse"] is True


def test_the_walk_skips_build_output_and_scans_sources(tmp_path):
    src = cls("import java.security.Signature;", 'Signature.getInstance("SHA256withRSA");')
    for d in ["src/main/java/p", "target/generated-sources/p", "build/tmp", ".gradle/x"]:
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "A.java").write_text(src)
    raw = run_java_analyzer(tmp_path, max_file_size=100_000, max_files=10)
    assert [f["file_path"] for f in raw["findings"]] == ["src/main/java/p/A.java"] and raw["files_scanned"] == 1
    assert {s["path"] for s in raw["skipped_dirs"]} == {"target", "build", ".gradle"}


def test_a_repository_with_three_languages_gets_all_three(tmp_path):
    from kyberlift.migration_planner import build_plan

    (tmp_path / "go.mod").write_text("module example.test/mixed\n\ngo 1.24\n")
    (tmp_path / "main.go").write_text(
        'package main\n\nimport "crypto/rsa"\n\nfunc f() { rsa.GenerateKey(nil, 2048) }\n'
    )
    (tmp_path / "tool.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")
    (tmp_path / "A.java").write_text(
        cls(
            "import javax.net.ssl.*;",
            'SSLContext.getInstance("TLSv1.2"); p.setNamedGroups(new String[] {"secp256r1"});',
        )
    )
    result = scan_path(tmp_path)
    got = {(f.language, f.source_evidence.rule_id, f.risk_level.value) for f in result.findings}
    assert got == {
        ("go", "go-rsa-keygen", "UNKNOWN"),
        ("python", "py-rsa-keygen", "UNKNOWN"),
        ("java", "java-tls-context", "UNKNOWN"),
        ("java", "java-tls-named-groups", "HIGH"),
    }
    assert [a.language for a in result.analyzers] == ["go", "python", "java"] and result.stats.files_scanned == 3
    java = [f for f in result.findings if f.language == "java"]
    assert all(
        "no migration recipe for Java" in f.recommended_next_step or "JDK" in f.recommended_next_step for f in java
    )
    plan = build_plan(result)
    assert len(plan.expert_review) >= 3  # Python and Java findings are never given a recipe


# ---- second round ----


def test_algorithm_names_built_from_literals_and_constants():
    imp = "import java.security.*;"
    assert rules(cls(imp, 'Signature.getInstance("SHA256" + "withRSA");')) == ["java-rsa-sign"]
    const = (
        "package p;\n"
        + imp
        + '\nclass A { static final String H = "SHA384"; Object f() throws Exception { return Signature.getInstance(H + "withECDSA"); } }'
    )
    (f,) = analyze_source("A.java", const)[0]
    assert f["rule_id"] == "java-ecdsa-sign" and f["attributes"]["jca_algorithm"] == "SHA384withECDSA"
    assert "joined" in f["assumptions"][0]
    # Anything not settled by the source stays unresolved.
    assert rules(cls(imp, 'Signature.getInstance("SHA256" + dyn);')) == ["java-jca-unresolved"]
    assert rules(cls(imp, 'Signature.getInstance("SHA256" + "with" + suffix());')) == ["java-jca-unresolved"]


def test_both_branches_of_a_conditional_are_reported():
    imp = "import java.security.KeyPairGenerator;"
    found = analyze_source("A.java", cls(imp, 'KeyPairGenerator.getInstance(dyn.isEmpty() ? "RSA" : "EC");'))[0]
    assert sorted(f["rule_id"] for f in found) == ["java-ec-key", "java-rsa-key"]
    assert all("both are reported" in f["assumptions"][0] for f in found)
    assert rules(cls(imp, 'KeyPairGenerator.getInstance(x ? "RSA" : dyn);')) == ["java-jca-unresolved"]
    assert rules(cls(imp, 'KeyPairGenerator.getInstance(a ? (b ? "RSA" : "EC") : "DSA");')) == ["java-jca-unresolved"]


def test_static_imports_of_jwt_constants():
    assert rules(cls("import static io.jsonwebtoken.SignatureAlgorithm.RS256;", "use(RS256);")) == ["java-jwt-sign"]
    assert rules(cls("import static com.nimbusds.jose.JWSAlgorithm.*;", "use(ES384, HS256);")) == ["java-jwt-sign"]
    # A static import of something else, or a bare name with no static import.
    assert rules(cls("import static com.acme.Algs.RS256;", "use(RS256);")) == []
    assert rules(cls("", "use(RS256);")) == []


def test_jdk_named_groups_set_as_a_system_property():
    (f,) = analyze_source("A.java", cls("", 'System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519");'))[0]
    assert f["rule_id"] == "java-tls-named-groups" and f["confidence"] == "HIGH"
    assert f["attributes"]["named_groups"] == ["X25519MLKEM768", "x25519"] and f["attributes"]["hybrid_listed"] is True
    assert rules(cls("", 'System.setProperty("jdk.tls.client.protocols", "TLSv1.3");')) == []
    assert rules(cls("", 'System.setProperty("jdk.tls.namedGroups", groups);')) == []
    own = "package p;\nclass System { static void setProperty(String a, String b) {} }\n"
    assert rules(own + 'class B { void f() { System.setProperty("jdk.tls.namedGroups", "x25519"); } }\n') == []


def test_more_tls_entry_points():
    (h,) = analyze_source("A.java", cls("import java.net.http.HttpClient;", "HttpClient.newHttpClient();"))[0]
    assert h["rule_id"] == "java-tls-context" and h["confidence"] == "MEDIUM" and "https://" in h["assumptions"][0]
    assert rules(cls("import org.apache.hc.core5.ssl.SSLContexts;", "SSLContexts.custom().build();")) == [
        "java-tls-context"
    ]
    # Naming HttpClient as a type is not a TLS context, and leaves no note behind.
    assert rules(cls("import java.net.http.HttpClient;", "HttpClient c = null;")) == []


def test_more_bouncy_castle_classes():
    bc = "import org.bouncycastle.crypto.engines.RSAEngine;\nimport org.bouncycastle.crypto.signers.Ed448Signer;"
    assert rules(cls(bc, "new RSAEngine(); new Ed448Signer(new byte[0]);")) == ["java-rsa-encrypt", "java-eddsa"]


# ---- Found in the real-world trial (docs/real-world-trial.md) ----

SPRING = "org.springframework.security.oauth2.jose.jws."


@pytest.mark.parametrize(
    ("imports", "body", "want"),
    [
        # Spring Security's defaults for the tokens it issues.
        (f"import {SPRING}SignatureAlgorithm;", "Object a = SignatureAlgorithm.RS256;", ["java-jwt-sign"]),
        (f"import {SPRING}SignatureAlgorithm;", "String n = SignatureAlgorithm.ES256.getName();", ["java-jwt-sign"]),
        (f"import {SPRING}JwsAlgorithms;", "String n = JwsAlgorithms.PS512;", ["java-jwt-sign"]),
        # HS256 is symmetric.
        (f"import {SPRING}MacAlgorithm;", "Object a = MacAlgorithm.HS256;", []),
        # Signature names used outside Signature.getInstance: a certificate signer, a constant.
        ("import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;",
         'Object s = new JcaContentSignerBuilder("SHA256withRSA").build(k);', ["java-rsa-sign"]),
        ("", 'String alg = "SHA384WithRSAEncryption";', ["java-rsa-sign"]),
        ("", 'String alg = "SHA256withECDSA";', ["java-ecdsa-sign"]),
        ("", 'String alg = dyn.equals("EC") ? "SHA256withECDSA" : "SHA256withRSA";', ["java-ecdsa-sign", "java-rsa-sign"]),
        # Reported once, by the call, when the name is passed straight to Signature.getInstance.
        ("import java.security.Signature;", 'Signature s = Signature.getInstance("SHA256withRSA");', ["java-rsa-sign"]),
        # An RSA cipher transformation held in an enum, as Spring Security's RsaAlgorithm does.
        ("", 'String t = "RSA/ECB/OAEPPadding";', ["java-rsa-encrypt"]),
        # A bare "RSA" could be a key generator, a key factory or a cipher: not reported on its own.
        ("", 'String t = "RSA";', []),
        # Not signature names: a hash, a sentence that contains one, a symmetric cipher.
        ("", 'String a = "SHA-256"; String b = "uses SHA256withRSA"; String c = "AES/GCM/NoPadding";', []),
    ],
)  # fmt: skip
def test_trial_misses_are_reported(imports, body, want):
    found, error = analyze_source("A.java", cls(imports, body))
    assert error is None
    assert [f["rule_id"] for f in found if f["rule_id"] != "java-import-only"] == want


def test_a_signature_name_literal_is_a_medium_confidence_reference():
    (f,) = analyze_source("A.java", cls("", 'String alg = "SHA256withRSA";'))[0]
    assert f["confidence"] == "MEDIUM" and f["evidence_type"] == "TOKEN_STRING_LITERAL"
    assert f["detection_kind"] == "API_REFERENCE" and f["attributes"]["jca_name"] == "SHA256withRSA"


def test_keyfactory_loads_keys_so_its_purpose_is_not_key_generation():
    body = 'KeyFactory f = KeyFactory.getInstance("RSA"); KeyPairGenerator g = KeyPairGenerator.getInstance("EC");'
    found, _ = analyze_source(
        "A.java", cls("import java.security.KeyFactory;\nimport java.security.KeyPairGenerator;", body)
    )
    assert [(f["algorithm"], f["cryptographic_purpose"]) for f in found] == [
        ("RSA", "UNKNOWN"),
        ("Elliptic curve (ECDSA or ECDH)", "KEY_GENERATION"),
    ]


@pytest.mark.parametrize(
    ("rel", "in_test"),
    [
        ("testsuite/utils/src/main/java/A.java", True),  # Keycloak's test-suite module
        ("itest/context/src/integration-test/java/A.java", True),
        ("core/src/testFixtures/java/A.java", True),
        ("core/src/test/java/A.java", True),
        ("core/src/main/java/ATest.java", True),
        ("core/src/main/java/A.java", False),
        ("contest/src/main/java/A.java", False),
    ],
)
def test_test_source_sets_and_test_suite_modules_are_test_code(rel, in_test):
    (f,) = analyze_source(rel, cls("", 'String alg = "SHA256withRSA";'))[0]
    assert f["in_test_file"] is in_test


def test_a_name_reported_where_a_constant_is_used_is_not_reported_again_at_the_constant():
    src = (
        "package p;\nimport java.security.Signature;\nclass A {\n"
        '  private static final String ALG = "SHA256withRSA";\n'
        "  Signature s() throws Exception { return Signature.getInstance(ALG); }\n}\n"
    )
    assert [(f["start_line"], f["rule_id"]) for f in analyze_source("A.java", src)[0]] == [(5, "java-rsa-sign")]


# ---- detection-improvement phase: fields, nested constants, BC names, OkHttp, SSLSocketFactory, Nimbus ----

KPG = "import java.security.KeyPairGenerator;"
SIG = "import java.security.Signature;"
SSL = "import javax.net.ssl.SSLParameters;"


def found(src: str) -> list[str]:
    return [r for r in rules(src) if r != "java-import-only"]


@pytest.mark.parametrize(
    ("src", "want"),
    [
        (
            f'package p;\n{SIG}\nclass A {{\n private final String alg = "SHA512withRSA";\n'
            " Signature f() throws Exception { return Signature.getInstance(this.alg); }\n}\n",
            ["java-rsa-sign"],
        ),
        (
            f'package p;\n{KPG}\nclass A {{\n static class Config {{ static final String KEYS = "EC"; }}\n'
            " Object f() throws Exception { return KeyPairGenerator.getInstance(Config.KEYS); }\n}\n",
            ["java-ec-key"],
        ),
        (cls(SIG, 'Signature.getInstance("SHA256withPLAIN-ECDSA", "BC");'), ["java-ecdsa-sign"]),
        (cls(SIG, 'Signature.getInstance("SHA256withECDDSA");'), ["java-ecdsa-sign"]),
        (
            cls("import javax.crypto.KeyAgreement;", 'KeyAgreement.getInstance("ECDHWITHSHA256KDF", "BC");'),
            ["java-key-agreement"],
        ),  # fmt: skip
        (cls(KPG, 'KeyPairGenerator.getInstance("ECMQV", "BC");'), ["java-ec-key"]),
        (
            f'package p;\n{SSL}\nclass A {{\n private static final String[] G = {{"secp384r1", "x25519"}};\n'
            " void f(SSLParameters p) { p.setNamedGroups(G); }\n}\n",
            ["java-tls-named-groups"],
        ),
        (
            f'package p;\n{SSL}\nclass A {{\n static final String[] G = new String[] {{"X25519MLKEM768"}};\n'
            " void f(SSLParameters p) { p.setNamedGroups(G); }\n}\n",
            ["java-tls-named-groups"],
        ),
        (cls("import com.nimbusds.jose.crypto.RSASSASigner;", "new RSASSASigner(dyn);"), ["java-jwt-sign"]),
        (cls("import com.nimbusds.jose.crypto.*;", "new ECDSAVerifier(dyn);"), ["java-jwt-sign"]),
        (cls("import com.nimbusds.jose.crypto.RSAEncrypter;", "new RSAEncrypter(dyn);"), ["java-rsa-encrypt"]),
        (cls("import okhttp3.OkHttpClient;", "new OkHttpClient();"), ["java-tls-context"]),
        (cls("import okhttp3.OkHttpClient;", "new OkHttpClient.Builder().build();"), ["java-tls-context"]),
        (cls("import javax.net.ssl.SSLSocketFactory;", "SSLSocketFactory.getDefault();"), ["java-tls-context"]),
    ],
)
def test_detection_phase_patterns_are_found(src, want):
    assert found(src) == want


@pytest.mark.parametrize(
    "src",
    [
        # A constant of a class declared in another file is not followed.
        cls(KPG, "KeyPairGenerator.getInstance(Other.KEYS);"),
        cls(SIG, 'Signature.getInstance("SHA256withHMAC");'),
        cls(SIG, 'Signature.getInstance("SHA256withSM2");'),
        f'package p;\n{SSL}\nclass A {{\n static String[] G = {{"x25519"}};\n void r() {{ G = load(); }}\n'
        " void f(SSLParameters p) { p.setNamedGroups(G); }\n}\n",
        f'package p;\n{SSL}\nclass A {{\n static final String[] G = {{X, "x25519"}};\n'
        " void f(SSLParameters p) { p.setNamedGroups(G); }\n}\n",
        cls("import com.nimbusds.jose.crypto.MACSigner;", "new MACSigner(dyn);"),
        cls("import com.nimbusds.jose.crypto.RSASSASigner;", "RSASSASigner s = null;"),
        cls("import okhttp3.OkHttpClient;", "OkHttpClient c = null;"),
        "package p;\nclass OkHttpClient {}\nclass A { void f() { new OkHttpClient(); } }\n",
        "package p;\nclass SSLSocketFactory { static Object getDefault() { return null; } }\n"
        "class A { void f() { SSLSocketFactory.getDefault(); } }\n",
    ],
)
def test_detection_phase_lookalikes_stay_unreported(src):
    assert found(src) in ([], ["java-jca-unresolved"])


def test_unresolvable_fields_stay_unresolved_rather_than_guessed():
    src = (
        f'package p;\n{SIG}\nclass A {{\n private String alg = "SHA512withRSA";\n void set(String a) {{ this.alg = a; }}\n'
        " Signature f() throws Exception { return Signature.getInstance(this.alg); }\n}\n"
    )
    # The call is unresolved; the name written at the field is still reported, as a MEDIUM literal reference.
    by_rule = {f["rule_id"]: f for f in analyze_source("A.java", src)[0]}
    assert set(by_rule) == {"java-jca-unresolved", "java-rsa-sign"}
    assert by_rule["java-rsa-sign"]["start_line"] == 4
    assert by_rule["java-rsa-sign"]["confidence"] == "MEDIUM"


def test_named_groups_from_a_constant_say_where_the_names_come_from():
    src = (
        f'package p;\n{SSL}\nclass A {{\n private static final String[] GROUPS = {{"secp384r1"}};\n'
        " void f(SSLParameters p) { p.setNamedGroups(GROUPS); }\n}\n"
    )
    (finding,) = analyze_source("A.java", src)[0]
    assert finding["attributes"]["named_groups"] == ["secp384r1"]
    assert finding["attributes"]["named_groups_constant"] == "GROUPS"
    assert finding["start_line"] == 5
