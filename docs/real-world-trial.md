# Real-world trial

Kyberlift's own benchmark sets were written by this project. To see how it behaves on code it has
never seen, version 0.3.0 was run on 14 well-known open-source projects on 2026-12-29, every miss
was traced, and the problems found were fixed in 0.4.0. This page records what was found, what was
fixed and what was not.

**Result.** No crash, timeout or harmful parse failure on 21,777 files; the largest project
(Keycloak, 8,883 Java files) took 18 seconds. In a random sample of 103 findings read against the
source, none pointed at code that does not use cryptography. The real problems were misses in a
few API families, test code labelled as product code, and a misleading skipped-folder list. All of
those are fixed; the items under [Not fixed](#not-fixed) remain.

## Projects

Scanned at the commit shown with `kyberlift scan <path> -f json`, analyzer binary prebuilt as in the
container image. Times include Python start-up. "In test code" is Kyberlift's own label.

| Project | Language | Commit | Files | Scan time | Findings (0.3.0 → 0.4.0) | In test code | HIGH |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| [smallstep/certificates](https://github.com/smallstep/certificates) | Go | `0c0bcbb` | 350 | 0.6 s | 556 → 559 | 360 | 55 |
| [cloudflare/cfssl](https://github.com/cloudflare/cfssl) | Go | `e67926c` | 259 | 0.4 s | 333 → 343 | 147 | 1 |
| [caddyserver/caddy](https://github.com/caddyserver/caddy) | Go | `63fe2f3` | 439 | 0.6 s | 168 → 168 | 97 | 14 |
| [nats-io/nats-server](https://github.com/nats-io/nats-server) | Go | `1644187` | 260 | 1.3 s | 159 → 159 | 115 | 8 |
| [traefik/traefik](https://github.com/traefik/traefik) | Go | `b66bd2d` | 874 | 0.8 s | 337 → 347 | 248 | 93 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | Python | `e930732` | 70 | 0.5 s | 163 → 166 | 109 | 6 |
| [certbot/certbot](https://github.com/certbot/certbot) | Python | `8ed2492` | 366 | 1.7 s | 52 → 57 | 24 | 1 |
| [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) | Python | `6908581` | 26 | 0.4 s | 34 → 49 | 29 | 0 |
| [mitmproxy/mitmproxy](https://github.com/mitmproxy/mitmproxy) | Python | `aea0660` | 585 | 1.9 s | 34 → 38 | 18 | 0 |
| [element-hq/synapse](https://github.com/element-hq/synapse) | Python | `80a1f44` | 1,046 | 7.1 s | 12 → 12 | 6 | 0 |
| [jwtk/jjwt](https://github.com/jwtk/jjwt) | Java | `fb71496` | 407 | 0.8 s | 1,231 → 1,244 | 22 | 3 |
| [spring-projects/spring-security](https://github.com/spring-projects/spring-security) | Java | `c09e55a` | 4,453 | 7.0 s | 451 → 626 | 405 | 7 |
| [netty/netty](https://github.com/netty/netty) | Java | `1031bcb` | 3,759 | 8.4 s | 267 → 366 | 151 | 0 |
| [keycloak/keycloak](https://github.com/keycloak/keycloak) | Java | `850d903` | 8,883 | 18.2 s | 530 → 583 | 242 | 9 |

Two files failed to parse, both Python 2 test resources (`testdata/test.py` in cfssl and an
integration-test script in Spring Security).

## How it was checked

- **False alarms.** A random sample (seed 7) of up to 6 product-code findings and 2 informational
  ones per project, 103 in all, each read against its source line.
- **Misses.** Each project's product code was searched for about 70 cryptographic API names (Go
  `crypto/*` calls, `tls.Config`, `x509` key functions; Python `cryptography`, `ssl`, pyOpenSSL,
  paramiko, JWT; Java JCA factories, JWT constants, signature names). Every line Kyberlift did not
  report within three lines was read and classified as a miss or not.

## Problems found and fixed in 0.4.0

| Problem | Seen in | Fix |
| --- | --- | --- |
| pyOpenSSL `SSL.Context(...)` was not reported | mitmproxy (4), Synapse (2), Certbot (2) | New rule `py-pyopenssl-context`, with how to check the bundled OpenSSL version |
| Spring Security's `SignatureAlgorithm.RS256` and `JwsAlgorithms` were not recognised | Spring's token defaults: `JwtGenerator`, `NimbusJwtEncoder`, OIDC ID tokens | Added to the JWT constant classes, also when followed by `.getName()` |
| Signature names such as `"SHA256withRSA"`, and RSA cipher transformations such as `"RSA/ECB/OAEPPadding"`, were reported only when passed straight to `Signature.getInstance` or `Cipher.getInstance` | Keycloak and Netty certificate signers (`JcaContentSignerBuilder`, `setSignatureAlgorithmName`); Spring Security's `RsaAlgorithm` enum behind its RSA encryptors; Keycloak's RSA key-encryption providers | Reported as a MEDIUM-confidence string-literal reference, once per name per line, and not where the same name is already reported at its use. A bare `"RSA"` is not reported: it could name a key generator, a key factory or a cipher |
| Keys read from encoded data were not reported | Go `x509.ParsePKCS1PrivateKey` and `ParseECPrivateKey` in cfssl, NATS, Traefik; Python `load_pem_private_key` in paramiko, Certbot, PyJWT | New rules `go-x509-parse-key` (PKCS #1 and SEC 1 fix the algorithm; PKCS #8 does not and is left alone) and `py-key-load` |
| Python files in a `tests/` or `test/` folder, and Java files in a `testsuite/` module or a Gradle or Maven test source set, were labelled as product code | 14 paramiko findings, 11 Keycloak, 4 PyJWT | Folder rules added; test code is rated lower, so this also corrects risk |
| The skipped-folder list repeated the Go analyzer's skips for every language | Certbot listed 17 `_internal` packages as ignored although Python scanned them | Each entry now says which analyzers skipped it |
| `KeyFactory.getInstance("RSA")` was labelled key generation | Spring Security, Keycloak | Its purpose is now unknown: it converts an existing key |

Each fix has tests, and the benchmark label scope was widened to match (see
[`benchmark.md`](benchmark.md)).

## Rerun with 0.6.0

The same 14 projects at the same commits were scanned on 2026-12-30 with the code before the 0.6.0
detection round (which already had the noise reductions below) and with 0.6.0. Every added finding
was read against its source line.

| Project | Findings | HIGH | Scan time |
| --- | ---: | ---: | ---: |
| smallstep/certificates | 536 → 536 | 31 → 31 | 0.7 s |
| cloudflare/cfssl | 343 → 343 | 1 → 1 | 1.4 s |
| caddyserver/caddy | 168 → 168 | 14 → 14 | 0.6 s |
| nats-io/nats-server | 159 → 159 | 8 → 8 | 1.6 s |
| traefik/traefik | 303 → 303 | 47 → 47 | 1.0 s |
| paramiko/paramiko | 166 → 166 | 6 → 6 | 0.7 s |
| certbot/certbot | 57 → 68 | 1 → 1 | 2.0 s |
| jpadilla/pyjwt | 49 → 49 | 0 → 0 | 0.5 s |
| mitmproxy/mitmproxy | 38 → 41 | 0 → 0 | 2.5 s |
| element-hq/synapse | 12 → 14 | 0 → 0 | 8.3 s |
| jwtk/jjwt | 1,244 → 1,244 | 3 → 3 | 0.8 s |
| spring-projects/spring-security | 626 → 630 | 7 → 8 | 9.5 s |
| netty/netty | 366 → 367 | 0 → 0 | 10.2 s |
| keycloak/keycloak | 583 → 588 | 9 → 9 | 21.9 s |

- **Added, all real:** 17 `requests`/`urllib3` TLS findings (one per file, MEDIUM), 9 Nimbus
  `RSASSASigner` uses and one `RSAEncrypter` (all in Spring Security tests; the encrypter is the one
  new HIGH), 4 `SSLSocketFactory.getDefault()`, one OkHttp client, one `setNamedGroups` with a
  constant array (a Keycloak test), and 3 `ed25519.NewKeyFromSeed` in cfssl. In cfssl and Spring
  Security, 10 import notices disappeared because the import is now matched to a use.
- **Unchanged:** the Go type changes of this round found nothing new in these five Go projects; the
  patterns they cover were not present, or were already reached another way.
- No crash, timeout or new parse error. Keycloak, the largest, took 22 seconds.
- Caddy's default cipher-suite list is still one HIGH finding per suite (a real preference); the
  lookup tables in Traefik and smallstep are still one LOW finding each. jjwt's 1,222 import
  notices still collapse to nine lines in the text report.

## Noise fixed after the first trial

- **Cipher-suite lookup tables** (Traefik's `pkg/tls/cipher.go`, smallstep's
  `authority/config/tls_options.go`) are one LOW `go-tls-cipher-suite-table` finding instead of a HIGH
  finding per entry. Caddy's `defaultCipherSuitesWithAESNI` is a real default and stays HIGH.
- **Import notices** are grouped by library in the text report, the Markdown summary and the
  dashboard.

## Not fixed

- **Authlib JWT** (`authlib.jose`), used by Synapse, is not recognised.
- **Unresolved `Cipher.getInstance(name)`** is not reported, because most such calls are AES. RSA
  encryption behind such a call is found only where its transformation string is written (as in
  Spring Security's `RsaAlgorithm` and Keycloak's providers).
- **Library internals.** Inside jjwt itself, the algorithm registry (`StandardSecureDigestAlgorithms`)
  is not reported; applications that use jjwt are found through `Jwts.SIG`.
- **Not measured here:** certificates, keys and TLS endpoints outside source code, and languages other
  than Go, Python and Java.

Several things that looked wrong were right: Traefik's 22 HIGH "Go default groups" findings are test
configurations capped at TLS 1.2, where the post-quantum group can never be negotiated, and
Kyberlift says so; and the 30 apparent duplicates are separate expressions on one line, such as four
signature algorithms in one Go list.
