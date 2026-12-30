package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ruleIDs(fs []Finding) string {
	ids := make([]string, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return strings.Join(ids, ",")
}

func TestAnalyzeSource(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{"plain call", `package p
import "crypto/rsa"
func f() { rsa.SignPSS(nil, nil, 0, nil, nil) }`, "go-rsa-sign"},
		{"aliased import", `package p
import r "crypto/rsa"
func f() { r.EncryptOAEP(nil, nil, nil, nil, nil) }`, "go-rsa-encrypt"},
		{"alias hides default name", `package p
import r "crypto/rsa"
func f() { var rsa x; rsa.SignPSS(); _ = r.PublicKey{} }`, "go-import-only"},
		{"shadowed package name", `package p
import "crypto/rsa"
func f(rsa fake) { rsa.SignPSS() }
var _ rsa.PublicKey`, "go-import-only"},
		{"wrong package same symbol", `package p
import rsa "example.test/notcrypto/rsa"
func f() { rsa.SignPSS() }`, ""},
		{"a map of cipher suites is one lookup table", `package p
import "crypto/tls"
var suites = map[string]uint16{
	"a": tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	"b": tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	"c": tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	"d": tls.TLS_AES_128_GCM_SHA256,
}`, "go-tls-cipher-suite-table"},
		{"a reverse map of cipher suites is one lookup table", `package p
import "crypto/tls"
var names = map[uint16]string{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: "a",
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: "b",
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256: "c",
}`, "go-tls-cipher-suite-table"},
		{"a map with two suites is reported entry by entry", `package p
import "crypto/tls"
var suites = map[string]uint16{"a": tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "b": tls.TLS_RSA_WITH_AES_128_GCM_SHA256}`, "go-tls-cipher-suite,go-tls-cipher-suite"},
		{"a slice of suites is a preference list, entry by entry", `package p
import "crypto/tls"
var prefs = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_GCM_SHA256}`, "go-tls-cipher-suite,go-tls-cipher-suite,go-tls-cipher-suite"},
		// Group lists built with append.
		{"group list built by append is resolved", `package p
import "crypto/tls"
func f() *tls.Config {
	var groups []tls.CurveID
	groups = append(groups, tls.X25519, tls.CurveP256)
	return &tls.Config{CurvePreferences: groups}
}`, "go-tls-explicit-classical-groups"},
		{"group list built from a literal and an append of the hybrid group", `package p
import "crypto/tls"
func f() *tls.Config {
	groups := []tls.CurveID{tls.X25519}
	groups = append(groups, tls.X25519MLKEM768)
	return &tls.Config{CurvePreferences: groups}
}`, "go-tls-explicit-pq-groups"},
		{"group list appended with an unknown slice stays unresolved", `package p
import "crypto/tls"
func f(extra []tls.CurveID) *tls.Config {
	var groups []tls.CurveID
	groups = append(groups, extra...)
	return &tls.Config{CurvePreferences: groups}
}`, "go-tls-unresolved-groups"},
		{"group list reassigned from a call stays unresolved", `package p
import "crypto/tls"
func load() []tls.CurveID { return nil }
func f() *tls.Config {
	var groups []tls.CurveID
	groups = append(groups, tls.X25519)
	groups = load()
	return &tls.Config{CurvePreferences: groups}
}`, "go-tls-unresolved-groups"},
		{"local group list literal is resolved", `package p
import "crypto/tls"
func f() *tls.Config {
	groups := []tls.CurveID{tls.CurveP384}
	return &tls.Config{CurvePreferences: groups}
}`, "go-tls-explicit-classical-groups"},
		{"empty local group list never appended is the default list", `package p
import "crypto/tls"
func f() *tls.Config {
	var groups []tls.CurveID
	return &tls.Config{CurvePreferences: groups}
}`, "go-tls-default-groups"},
		{"append after the config is built does not count", `package p
import "crypto/tls"
func f() *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768}
	cfg := &tls.Config{CurvePreferences: groups}
	groups = append(groups, tls.CurveP256)
	return cfg
}`, "go-tls-explicit-pq-groups"},
		{"PKCS #1 key parsing is RSA", `package p
import "crypto/x509"
func f(b []byte) { x509.ParsePKCS1PrivateKey(b) }`, "go-x509-parse-key"},
		{"SEC 1 key encoding is an elliptic curve", `package p
import "crypto/x509"
func f(k any) { x509.MarshalECPrivateKey(nil) }`, "go-x509-parse-key"},
		{"PKCS #8 parsing does not fix the algorithm", `package p
import "crypto/x509"
func f(b []byte) { x509.ParsePKCS8PrivateKey(b) }`, "go-import-only"},
		{"comment and string only", `package p
// rsa.GenerateKey(rand.Reader, 2048)
const s = "crypto/rsa rsa.SignPSS ecdsa.Sign"`, ""},
		{"import only", `package p
import _ "crypto/ecdsa"`, "go-import-only"},
		{"dot import is resolved", `package p
import . "crypto/rsa"
func f() { SignPSS(nil, nil, 0, nil, nil) }`, "go-rsa-sign"},
		{"dot import does not claim a locally declared name", `package p
import . "crypto/rsa"
func SignPSS(a, b, c, d, e any) {}
func f() { SignPSS(nil, nil, 0, nil, nil) }`, "go-import-only"},
		{"method on a parameter of a key type", `package p
import "crypto/rsa"
func f(k *rsa.PrivateKey) { k.Sign(nil, nil, nil) }`, "go-rsa-sign"},
		{"method on a key from a constructor", `package p
import "crypto/ecdsa"
func f() { k, _ := ecdsa.GenerateKey(nil, nil); k.Sign(nil, nil, nil) }`, "go-ecdsa-keygen,go-ecdsa-sign"},
		{"method on a struct field through an interface variable", `package p
import ("crypto"; "crypto/ecdsa")
type T struct{ key *ecdsa.PrivateKey }
func (t T) f() { var s crypto.Signer = t.key; s.Sign(nil, nil, nil) }`, "go-ecdsa-sign"},
		{"method on an unrelated local type is not crypto", `package p
import "crypto/rsa"
type local struct{}
func (local) Sign(a, b, c any) {}
func Size(k *rsa.PublicKey) int { return k.Size() }
func f() { var l local; l.Sign(nil, nil, nil) }`, "go-import-only"},
		{"dsa key generation and signing", `package p
import "crypto/dsa"
func f() { var k dsa.PrivateKey; dsa.GenerateKey(&k, nil); dsa.Sign(nil, &k, nil) }`, "go-dsa-keygen,go-dsa-sign"},
		{"net/http serves TLS with default groups", `package p
import "net/http"
func f() { _ = http.ListenAndServeTLS(":443", "c", "k", nil) }`, "go-tls-default-groups"},
		{"jwt signing method names the algorithm", `package p
import "github.com/golang-jwt/jwt/v5"
func f() { _ = jwt.NewWithClaims(jwt.SigningMethodRS256, nil) }`, "go-rsa-sign"},
		{"jwt elliptic signing method", `package p
import "github.com/golang-jwt/jwt/v5"
func f() { _ = jwt.NewWithClaims(jwt.SigningMethodES384, nil) }`, "go-ecdsa-sign"},
		{"function value reference", `package p
import "crypto/ecdsa"
var signer = ecdsa.SignASN1`, "go-ecdsa-sign"},
		{"parenthesised call", `package p
import "crypto/ed25519"
func f() { (ed25519.Sign)(nil, nil) }`, "go-ed25519-sign"},
		{"symmetric only", `package p
import ("crypto/aes"; "crypto/sha256")
func f() { aes.NewCipher(nil); sha256.New() }`, ""},
		{"ecdh method heuristic needs import", `package p
func f(k key) { k.ECDH(nil) }`, ""},
		{"ecdh method heuristic", `package p
import "crypto/ecdh"
func f(k *ecdh.PrivateKey, p *ecdh.PublicKey) { k.ECDH(p) }`, "go-ecdh-agree"},
		{"tls classical", `package p
import "crypto/tls"
var c = tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}}`, "go-tls-explicit-classical-groups"},
		{"tls hybrid", `package p
import "crypto/tls"
var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}`, "go-tls-explicit-pq-groups"},
		{"tls go1.26 hybrid names", `package p
import "crypto/tls"
var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256}}`, "go-tls-explicit-pq-groups"},
		{"tls defaults", `package p
import "crypto/tls"
var c = &tls.Config{}`, "go-tls-default-groups"},
		{"tls nil groups are defaults", `package p
import "crypto/tls"
var c = &tls.Config{CurvePreferences: nil}`, "go-tls-default-groups"},
		{"tls empty groups are defaults", `package p
import "crypto/tls"
var c = &tls.Config{CurvePreferences: []tls.CurveID{}}`, "go-tls-default-groups"},
		{"tls numeric group unresolved", `package p
import "crypto/tls"
var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, 4588}}`, "go-tls-unresolved-groups"},
		{"tls variable groups unresolved", `package p
import "crypto/tls"
var c = &tls.Config{CurvePreferences: g}`, "go-tls-unresolved-groups"},
		{"tls assignment", `package p
import "crypto/tls"
func f(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} }`, "go-tls-explicit-classical-groups"},
		{"non tls Config type", `package p
import "example.test/other"
var c = other.Config{CurvePreferences: nil}`, ""},
		{"circl mldsa", `package p
import "github.com/cloudflare/circl/sign/mldsa/mldsa65"
func f() { mldsa65.GenerateKey(nil) }`, "go-circl-mldsa"},
		{"key held in a map", `package p
import "crypto/ed25519"
func f(m map[string]ed25519.PrivateKey) { k := m["a"]; k.Sign(nil, nil, nil) }`, "go-ed25519-sign"},
		{"key from a map with comma-ok", `package p
import "crypto/rsa"
func f(m map[string]*rsa.PrivateKey) { if k, ok := m["a"]; ok { k.Sign(nil, nil, nil) } }`, "go-rsa-sign"},
		{"key ranged over a slice", `package p
import "crypto/rsa"
func f(ks []*rsa.PrivateKey) { for _, k := range ks { k.Sign(nil, nil, nil) } }`, "go-rsa-sign"},
		{"the range index is not the key", `package p
import "crypto/rsa"
type idx int
func (idx) Sign(a, b, c any) {}
func f(ks map[idx]*rsa.PrivateKey) { for i := range ks { i.Sign(nil, nil, nil) } }`, "go-import-only"},
		{"indexed directly", `package p
import "crypto/ecdsa"
func f(ks []*ecdsa.PrivateKey) { ks[0].Sign(nil, nil, nil) }`, "go-ecdsa-sign"},
		{"type alias of a key type", `package p
import "crypto/rsa"
type K = *rsa.PrivateKey
func f(k K) { k.Sign(nil, nil, nil) }`, "go-rsa-sign"},
		{"a defined type is not an alias and has no key methods", `package p
import "crypto/rsa"
type K rsa.PrivateKey
func (K) Sign(a, b, c any) {}
func f(k K) { k.Sign(nil, nil, nil) }`, "go-import-only"},
		{"result of a function in this package", `package p
import "crypto/ecdsa"
func load() *ecdsa.PrivateKey { return nil }
func f() { load().Sign(nil, nil, nil) }`, "go-ecdsa-sign"},
		{"second result of a local function is not the key", `package p
import "crypto/ecdsa"
type other struct{}
func (other) Sign(a, b, c any) {}
func load() (*ecdsa.PrivateKey, other) { return nil, other{} }
func f() { _, o := load(); o.Sign(nil, nil, nil) }`, "go-import-only"},
		{"a local variable shadows the package function", `package p
import "crypto/ecdsa"
type other struct{}
func (other) Sign(a, b, c any) {}
func load() *ecdsa.PrivateKey { return nil }
func f() { load := func() other { return other{} }; load().Sign(nil, nil, nil) }`, "go-import-only"},
		{"result of a method in this package", `package p
import "crypto/rsa"
type V struct{}
func (V) key() *rsa.PrivateKey { return nil }
func f(v V) { v.key().Sign(nil, nil, nil) }`, "go-rsa-sign"},
		{"field promoted from an embedded struct", `package p
import "crypto/ecdsa"
type base struct{ key *ecdsa.PrivateKey }
type S struct{ base }
func (s S) f() { s.key.Sign(nil, nil, nil) }`, "go-ecdsa-sign"},
		{"ambiguous promoted field resolves to nothing", `package p
import ("crypto/ecdsa"; "crypto/rsa")
type a struct{ key *ecdsa.PrivateKey }
type b struct{ key *rsa.PrivateKey }
type S struct{ a; b }
func (s S) f() { s.key.Sign(nil, nil, nil) }`, "go-import-only,go-import-only"},
		{"field of a struct parameter", `package p
import "crypto/rsa"
type V struct{ k *rsa.PrivateKey }
func f(v *V) { v.k.Sign(nil, nil, nil) }`, "go-rsa-sign"},
		{"curve list returned by a helper", `package p
import "crypto/tls"
func groups() []tls.CurveID { return []tls.CurveID{tls.CurveP256} }`, "go-tls-explicit-classical-groups"},
		{"curve list in a closure is not the helper's result", `package p
import "crypto/tls"
func groups() []tls.CurveID { _ = func() []tls.CurveID { return []tls.CurveID{tls.CurveP256} }; return nil }`, "go-import-only"},
		{"tls 1.2 cipher suites", `package p
import "crypto/tls"
var s = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_GCM_SHA256}`, "go-tls-cipher-suite,go-tls-cipher-suite"},
		{"tls 1.3 cipher suites name no key exchange", `package p
import "crypto/tls"
var s = []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256}`, "go-import-only"},
		{"nacl box", `package p
import "golang.org/x/crypto/nacl/box"
func f() { box.GenerateKey(nil); box.Seal(nil, nil, nil, nil, nil); box.SealAfterPrecomputation(nil, nil, nil, nil) }`, "go-nacl-box-keygen,go-nacl-box"},
		{"ssh public key auth and explicit kex", `package p
import "golang.org/x/crypto/ssh"
func f(s ssh.Signer) { _ = ssh.ClientConfig{Auth: []ssh.AuthMethod{ssh.PublicKeys(s)}, Config: ssh.Config{KeyExchanges: []string{"curve25519-sha256"}}} }`, "go-ssh-publickey-auth,go-ssh-kex"},
		{"ssh config without a kex list is not reported", `package p
import "golang.org/x/crypto/ssh"
func f() { _ = ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{ssh.Password("x")}} }`, "go-import-only"},
		{"a KeyExchanges field of an unrelated type", `package p
import "example.test/other"
var c = other.Config{KeyExchanges: []string{"curve25519-sha256"}}`, ""},
		{"type assertion", `package p
import "crypto/rsa"
func f(v any) { k := v.(*rsa.PrivateKey); k.Sign(nil, nil, nil) }`, "go-rsa-sign"},
		{"type assertion with comma-ok", `package p
import "crypto/ecdsa"
func f(v any) { if k, ok := v.(*ecdsa.PrivateKey); ok { k.Sign(nil, nil, nil) } }`, "go-ecdsa-sign"},
		{"assertion to an interface says nothing", `package p
import ("crypto"; "crypto/rsa")
var _ *rsa.PrivateKey
func f(v any) { s := v.(crypto.Signer); s.Sign(nil, nil, nil) }`, "go-import-only"},
		{"type switch narrows the key type in its case", `package p
import "crypto/rsa"
func f(v any) { switch k := v.(type) { case *rsa.PrivateKey: k.Sign(nil, nil, nil) } }`, "go-rsa-sign"},
		// Type switches: only a case naming exactly one key type narrows the variable.
		{"type switch case with two types does not narrow", `package p
import ("crypto/rsa"; "crypto/ecdsa")
func f(v any) { switch k := v.(type) { case *rsa.PrivateKey, *ecdsa.PrivateKey: _ = k } }`, "go-import-only,go-import-only"},
		{"type switch narrowing stays in its own case", `package p
import "crypto/rsa"
type other struct{}
func (other) Sign(a, b, c any) {}
func f(v any) { switch k := v.(type) { case *rsa.PrivateKey: _ = k; case other: k.Sign(nil, nil, nil) } }`, "go-import-only"},
		// Generics.
		{"field of a generic struct instantiated with a key type", `package p
import ("crypto"; "crypto/ecdsa")
type Holder[T any] struct{ Key T }
func f(h Holder[*ecdsa.PrivateKey]) { h.Key.Sign(nil, nil, crypto.SHA256) }`, "go-ecdsa-sign"},
		{"generic struct built with a key type", `package p
import ("crypto"; "crypto/rsa")
type Pair[A, B any] struct{ First A; Second B }
func f(k *rsa.PrivateKey) { p := Pair[string, *rsa.PrivateKey]{Second: k}; p.Second.Sign(nil, nil, crypto.SHA256) }`, "go-rsa-sign"},
		{"generic struct instantiated with something else", `package p
import "crypto/rsa"
type signer struct{}
func (signer) Sign(a, b, c any) {}
type Holder[T any] struct{ Key T }
var _ rsa.PublicKey
func f(h Holder[signer]) { h.Key.Sign(nil, nil, nil) }`, "go-import-only"},
		// Closures.
		{"closure returning a key", `package p
import ("crypto"; "crypto/ed25519")
func f(seed []byte) { key := func() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed) }; key().Sign(nil, nil, crypto.Hash(0)) }`, "go-ed25519-keygen,go-ed25519-sign"},
		{"closure returning something else", `package p
import "crypto/ed25519"
type other struct{}
func (other) Sign(a, b, c any) {}
var _ ed25519.PublicKey
func f() { mk := func() other { return other{} }; mk().Sign(nil, nil, nil) }`, "go-import-only"},
		// Interfaces.
		{"interface method declared to return a key", `package p
import ("crypto"; "crypto/rsa")
type Keys interface{ Signing() *rsa.PrivateKey }
func f(k Keys) { k.Signing().Sign(nil, nil, crypto.SHA256) }`, "go-rsa-sign"},
		{"interface method returning crypto.Signer stays unresolved", `package p
import ("crypto"; "crypto/rsa")
type Keys interface{ Signing() crypto.Signer }
var _ rsa.PublicKey
func f(k Keys) { k.Signing().Sign(nil, nil, crypto.SHA256) }`, "go-import-only"},
		// Containers of structs.
		{"key field of a struct in a slice", `package p
import ("crypto"; "crypto/rsa")
type slot struct{ key *rsa.PrivateKey }
func f(slots []slot) { for _, s := range slots { s.key.Sign(nil, nil, crypto.SHA256) } }`, "go-rsa-sign"},
		{"key field of a struct in a map", `package p
import ("crypto"; "crypto/ecdsa")
type entry struct{ key *ecdsa.PrivateKey }
func f(m map[string]entry) { m["a"].key.Sign(nil, nil, crypto.SHA256) }`, "go-ecdsa-sign"},
		{"other field of a struct in a slice", `package p
import "crypto/rsa"
type signer struct{}
func (signer) Sign(a, b, c any) {}
type slot struct{ key *rsa.PrivateKey; s signer }
func f(slots []slot) { for _, x := range slots { x.s.Sign(nil, nil, nil) } }`, "go-import-only"},
		// Pointers.
		{"key behind a pointer to a pointer", `package p
import ("crypto"; "crypto/ecdsa")
func f(pk **ecdsa.PrivateKey) { (*pk).Sign(nil, nil, crypto.SHA256) }`, "go-ecdsa-sign"},
		{"dereferenced pointer to something else", `package p
import "crypto/ecdsa"
type signer struct{}
func (signer) Sign(a, b, c any) {}
var _ ecdsa.PublicKey
func f(p **signer) { (*p).Sign(nil, nil, nil) }`, "go-import-only"},
		{"received from a channel", `package p
import "crypto/ed25519"
func f(ch <-chan ed25519.PrivateKey) { k := <-ch; k.Sign(nil, nil, nil) }`, "go-ed25519-sign"},
		{"ranged over a channel", `package p
import "crypto/rsa"
func f(ch chan *rsa.PrivateKey) { for k := range ch { k.Sign(nil, nil, nil) } }`, "go-rsa-sign"},
		{"channel of something else", `package p
import "crypto/rsa"
type other struct{}
func (other) Sign(a, b, c any) {}
var _ rsa.PublicKey
func f(ch chan other) { k := <-ch; k.Sign(nil, nil, nil) }`, "go-import-only"},
		{"nested struct field", `package p
import "crypto/ecdsa"
type keys struct{ signing *ecdsa.PrivateKey }
type S struct{ k keys }
func (s *S) f() { s.k.signing.Sign(nil, nil, nil) }`, "go-ecdsa-sign"},
		{"nested field of a struct that has no such field", `package p
import "crypto/ecdsa"
type other struct{}
func (other) Sign(a, b, c any) {}
type keys struct{ signing other }
type S struct{ k keys; e *ecdsa.PrivateKey }
func (s *S) f() { s.k.signing.Sign(nil, nil, nil) }`, "go-import-only"},
		{"method value", `package p
import "crypto/rsa"
func f(k *rsa.PrivateKey) { sign := k.Sign; _ = sign }`, "go-rsa-sign"},
		{"method value of something else", `package p
import "crypto/rsa"
var _ rsa.PublicKey
type other struct{}
func (other) Sign() {}
func f(o other) { s := o.Sign; _ = s }`, "go-import-only"},
		{"x509 parse with a single documented key type", `package p
import "crypto/x509"
func f(der []byte) { k, _ := x509.ParsePKCS1PrivateKey(der); k.Sign(nil, nil, nil) }`, "go-x509-parse-key,go-rsa-sign"},
		{"x509 parse that returns any is not resolved", `package p
import "crypto/x509"
type signer interface{ Sign(a, b, c any) }
func f(der []byte) { k, _ := x509.ParsePKCS8PrivateKey(der); k.(signer).Sign(nil, nil, nil) }`, "go-import-only"},
		{"ssh fields set by assignment", `package p
import "golang.org/x/crypto/ssh"
func f() { c := &ssh.ClientConfig{}; c.KeyExchanges = []string{"curve25519-sha256"}; c.HostKeyAlgorithms = []string{"ssh-ed25519"} }`, "go-ssh-kex,go-ssh-hostkey-algorithms"},
		{"ssh-looking field of another type", `package p
import "golang.org/x/crypto/ssh"
type mine struct{ KeyExchanges []string }
var _ ssh.Signer
func f() { m := mine{}; m.KeyExchanges = []string{"curve25519-sha256"} }`, "go-import-only"},
		{"nacl sign", `package p
import "golang.org/x/crypto/nacl/sign"
func f(k *[64]byte) { sign.Sign(nil, nil, k) }`, "go-nacl-sign"},
		{"versioned import path default name", `package p
import "example.test/lib/v2"
func f() { lib.Do() }`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := analyzeSource("x.go", []byte(tc.src))
			if res.ParseError != "" {
				t.Fatalf("unexpected parse error: %s", res.ParseError)
			}
			if got := ruleIDs(res.Findings); got != tc.want {
				t.Fatalf("rules = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEvidenceAndLocation(t *testing.T) {
	src := "package p\n\nimport r \"crypto/rsa\"\n\nfunc f() {\n\t_, _ = r.SignPKCS1v15(nil, nil, 0, nil)\n}\n"
	res := analyzeSource("dir/x_test.go", []byte(src))
	if len(res.Findings) != 1 {
		t.Fatalf("got %d findings", len(res.Findings))
	}
	f := res.Findings[0]
	if f.StartLine != 6 || f.EndLine != 6 || f.Symbol != "crypto/rsa.SignPKCS1v15" || f.Library != "crypto/rsa" ||
		f.DetectionKind != KindConfirmedCall || f.Purpose != PurposeDigitalSignature || !f.InTestFile ||
		!strings.Contains(f.Snippet, "r.SignPKCS1v15") {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

func TestTLSAttributes(t *testing.T) {
	src := `package p
import "crypto/tls"
var c = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}`
	f := analyzeSource("x.go", []byte(src)).Findings[0]
	if f.Attributes["max_version_below_tls13"] != true || f.Attributes["min_version"] != "tls.VersionTLS12" {
		t.Fatalf("attributes = %v", f.Attributes)
	}
}

func TestMalformedInputNeverPanics(t *testing.T) {
	inputs := []string{"", "\x00\x01\x02", "package", "package p\nimport \"crypto/rsa\nfunc(", "package p\nfunc f( {",
		"package p\nimport \"crypto/tls\"\nvar c = tls.Config{CurvePreferences: []tls.CurveID{", strings.Repeat("{", 5000)}
	for _, in := range inputs {
		res := analyzeSource("bad.go", []byte(in))
		if res.ParseError == "" {
			t.Errorf("expected a parse error for %q", in)
		}
	}
}

func TestPartialParseStillReportsRecoveredCalls(t *testing.T) {
	src := "package p\nimport \"crypto/rsa\"\nfunc ok() { rsa.SignPSS(nil, nil, 0, nil, nil) }\nfunc broken( {\n"
	res := analyzeSource("x.go", []byte(src))
	if res.ParseError == "" || ruleIDs(res.Findings) != "go-rsa-sign" {
		t.Fatalf("err=%q rules=%q", res.ParseError, ruleIDs(res.Findings))
	}
	if res.Findings[0].Attributes["partial_parse"] != true {
		t.Fatal("partial_parse attribute missing")
	}
}

func TestDebugDirective(t *testing.T) {
	res := analyzeSource("main.go", []byte("//go:debug tlsmlkem=0\npackage main\n"))
	if len(res.Directives) != 1 || res.Directives[0].Setting != "tlsmlkem=0" {
		t.Fatalf("directives = %+v", res.Directives)
	}
}

func TestParseGoMod(t *testing.T) {
	mi := parseGoMod("svc/go.mod", []byte("module example.test/svc // c\n\ngo 1.23.4\ntoolchain go1.24.7\n\ngodebug (\n\tdefault=go1.21\n\ttlsmlkem=0\n)\ngodebug x509sha1=1\nrequire (\n\tgo 9.9.9\n)\n"))
	if mi.Module != "example.test/svc" || mi.GoVersion != "1.23.4" || mi.Toolchain != "go1.24.7" || mi.Dir != "svc" ||
		strings.Join(mi.Godebug, ",") != "default=go1.21,tlsmlkem=0,x509sha1=1" {
		t.Fatalf("module info = %+v", mi)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanSkipsIgnoredLargeAndSymlinkedFiles(t *testing.T) {
	const vuln = "package p\nimport \"crypto/rsa\"\nfunc f() { rsa.SignPSS(nil, nil, 0, nil, nil) }\n"
	root, outside := t.TempDir(), t.TempDir()
	write(t, filepath.Join(root, "a.go"), vuln)
	write(t, filepath.Join(root, "vendor", "v.go"), vuln)
	write(t, filepath.Join(root, ".hidden", "h.go"), vuln)
	write(t, filepath.Join(root, "node_modules", "n.go"), vuln)
	write(t, filepath.Join(root, "testdata", "t.go"), vuln)
	write(t, filepath.Join(root, "big.go"), vuln+"//"+strings.Repeat("x", 4096)+"\n")
	write(t, filepath.Join(root, "notes.txt"), "rsa.SignPSS")
	write(t, filepath.Join(outside, "secret.go"), vuln)
	if err := os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(root, "link.go")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	rep, err := scan(root, options{maxFileSize: 2048, maxFiles: 100})
	if err != nil {
		t.Fatal(err)
	}
	if rep.FilesScanned != 1 || len(rep.Findings) != 1 || rep.Findings[0].FilePath != "a.go" {
		t.Fatalf("scanned=%d findings=%+v", rep.FilesScanned, rep.Findings)
	}
	reasons := map[string]string{}
	for _, s := range rep.SkippedFiles {
		reasons[s.Path] = s.Reason
	}
	if !strings.Contains(reasons["big.go"], "larger than limit") || reasons["link.go"] != "symlink not followed" {
		t.Fatalf("skipped files = %v", reasons)
	}
	if len(rep.SkippedDirs) != 4 {
		t.Fatalf("skipped dirs = %+v", rep.SkippedDirs)
	}
}

func TestScanFileLimitAndErrors(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a.go"), "package p\n")
	write(t, filepath.Join(root, "b.go"), "package p\n")
	rep, err := scan(root, options{maxFileSize: 1 << 20, maxFiles: 1})
	if err != nil || !rep.Truncated || rep.FilesScanned != 1 {
		t.Fatalf("err=%v truncated=%v scanned=%d", err, rep.Truncated, rep.FilesScanned)
	}
	if _, err := scan(filepath.Join(root, "missing"), options{1, 1}); err == nil {
		t.Fatal("expected error for missing directory")
	}
	if _, err := scan(filepath.Join(root, "a.go"), options{1, 1}); err == nil {
		t.Fatal("expected error for file target")
	}
}

func findingsOf(t *testing.T, src string) []Finding {
	t.Helper()
	res := analyzeSource("x.go", []byte(src))
	if res.ParseError != "" {
		t.Fatalf("parse error: %s", res.ParseError)
	}
	return res.Findings
}

const tlsHead = "package p\n\nimport \"crypto/tls\"\n\n"

func TestAssignmentAfterLiteralSupersedesTheLiteral(t *testing.T) {
	fs := findingsOf(t, tlsHead+`func f(name string) *tls.Config {
	cfg := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13}
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	return cfg
}
`)
	if ruleIDs(fs) != "go-tls-explicit-classical-groups" {
		t.Fatalf("rules = %s", ruleIDs(fs))
	}
	a := fs[0].Attributes
	if a["receiver"] != "literal" || a["receiver_literal_line"] != 6 || a["max_version_resolved"] != true ||
		a["min_version"] != "tls.VersionTLS13" || fs[0].Confidence != "HIGH" || len(fs[0].Assumptions) != 0 {
		t.Fatalf("attributes = %v assumptions = %v", a, fs[0].Assumptions)
	}
}

func TestConditionalAssignmentKeepsBothFindings(t *testing.T) {
	fs := findingsOf(t, tlsHead+`func f(legacy bool) *tls.Config {
	cfg := &tls.Config{}
	if legacy {
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	}
	return cfg
}
`)
	if ruleIDs(fs) != "go-tls-default-groups,go-tls-explicit-classical-groups" {
		t.Fatalf("rules = %s", ruleIDs(fs))
	}
	lines, ok := fs[0].Attributes["curve_preferences_assigned_lines"].([]int)
	if !ok || len(lines) != 1 || lines[0] != 8 {
		t.Fatalf("attributes = %v", fs[0].Attributes)
	}
	if fs[1].Attributes["receiver"] != "literal" || fs[1].Attributes["max_version_resolved"] != true {
		t.Fatalf("attributes = %v", fs[1].Attributes)
	}
}

func TestReboundVariableIsNotAttributedToOneLiteral(t *testing.T) {
	fs := findingsOf(t, tlsHead+`func f() *tls.Config {
	cfg := &tls.Config{}
	cfg = other()
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	return cfg
}
`)
	if ruleIDs(fs) != "go-tls-default-groups,go-tls-explicit-classical-groups" {
		t.Fatalf("rules = %s", ruleIDs(fs))
	}
	if fs[1].Attributes["receiver"] != "declared-type" || fs[1].Attributes["max_version_resolved"] != false {
		t.Fatalf("attributes = %v", fs[1].Attributes)
	}
}

func TestParameterAndUnresolvedReceivers(t *testing.T) {
	fs := findingsOf(t, tlsHead+`func byParam(cfg *tls.Config) { cfg.CurvePreferences = []tls.CurveID{tls.X25519} }
func byField(s *server) { s.tls.CurvePreferences = []tls.CurveID{tls.X25519} }
func byCall() { c := build(); c.CurvePreferences = groups }
`)
	if len(fs) != 3 {
		t.Fatalf("got %d findings", len(fs))
	}
	if fs[0].Attributes["receiver"] != "declared-type" || fs[0].Confidence != "HIGH" || fs[0].Attributes["max_version_resolved"] != false {
		t.Fatalf("parameter: %v", fs[0].Attributes)
	}
	if fs[1].Attributes["receiver"] != "unresolved" || fs[1].Confidence != "HIGH" { // typed []tls.CurveID literal
		t.Fatalf("field: %v %s", fs[1].Attributes, fs[1].Confidence)
	}
	if fs[2].RuleID != "go-tls-unresolved-groups" || fs[2].Attributes["receiver"] != "unresolved" {
		t.Fatalf("call: %+v", fs[2])
	}
}

func TestMaxVersionTracking(t *testing.T) {
	cases := []struct {
		name, body                  string
		below, unresolved, resolved any
	}{
		{"cap assigned later", "cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n\tcfg.MaxVersion = tls.VersionTLS12\n\treturn cfg", true, nil, true},
		{"numeric cap in literal", "return &tls.Config{MaxVersion: 0x0303, CurvePreferences: []tls.CurveID{tls.X25519}}", true, nil, true},
		{"tls13 max", "return &tls.Config{MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}", nil, nil, true},
		{"zero max means default", "return &tls.Config{MaxVersion: 0, CurvePreferences: []tls.CurveID{tls.X25519}}", nil, nil, true},
		{"computed max", "return &tls.Config{MaxVersion: maxFromEnv(), CurvePreferences: []tls.CurveID{tls.X25519}}", nil, true, false},
		{"computed max assigned later", "cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n\tcfg.MaxVersion = limit\n\treturn cfg", nil, true, false},
	}
	for _, tc := range cases {
		fs := findingsOf(t, tlsHead+"func f() *tls.Config {\n\t"+tc.body+"\n}\n")
		if len(fs) != 1 {
			t.Fatalf("%s: %d findings", tc.name, len(fs))
		}
		a := fs[0].Attributes
		if a["max_version_below_tls13"] != tc.below || a["max_version_unresolved"] != tc.unresolved || a["max_version_resolved"] != tc.resolved {
			t.Errorf("%s: attributes = %v", tc.name, a)
		}
	}
}

func TestBindingAttributes(t *testing.T) {
	fs := findingsOf(t, `package svc

import (
	"crypto/x509"
	secure "crypto/tls"
)

var Shared = &secure.Config{CurvePreferences: []secure.CurveID{secure.X25519}}

func New(cert secure.Certificate, pool *x509.CertPool, host string, extra ...string) (*secure.Config, error) {
	return &secure.Config{CurvePreferences: []secure.CurveID{secure.X25519}}, nil
}

func (s *srv) method() secure.Config {
	return secure.Config{CurvePreferences: []secure.CurveID{secure.X25519}}
}
`)
	// crypto/x509 is only used for a type here, so it is an import-only note.
	if ruleIDs(fs) != "go-import-only,go-tls-explicit-classical-groups,go-tls-explicit-classical-groups,go-tls-explicit-classical-groups" {
		t.Fatalf("rules = %s", ruleIDs(fs))
	}
	fs = fs[1:]
	pv, ok := fs[0].Attributes["package_var"].(map[string]any)
	if !ok || pv["name"] != "Shared" || pv["pointer"] != true || fs[0].Attributes["package_name"] != "svc" {
		t.Fatalf("package var: %v", fs[0].Attributes)
	}
	fn, ok := fs[1].Attributes["enclosing_function"].(map[string]any)
	if !ok || fn["name"] != "New" || fn["is_method"] != false || fn["variadic"] != true {
		t.Fatalf("function: %v", fs[1].Attributes)
	}
	var canon []string
	for _, p := range fn["params"].([]map[string]any) {
		canon = append(canon, p["name"].(string)+" "+p["canonical"].(string))
	}
	if strings.Join(canon, "|") != "cert crypto/tls.Certificate|pool *crypto/x509.CertPool|host string|extra ...string" {
		t.Fatalf("params: %v", canon)
	}
	results := fn["results"].([]map[string]any)
	if len(results) != 2 || results[0]["canonical"] != "*crypto/tls.Config" || results[1]["canonical"] != "error" {
		t.Fatalf("results: %v", results)
	}
	m := fs[2].Attributes["enclosing_function"].(map[string]any)
	if m["is_method"] != true || m["results"].([]map[string]any)[0]["canonical"] != "crypto/tls.Config" {
		t.Fatalf("method: %v", m)
	}
}

func TestGeneratedHarnessFilesAreSkippedOnlyWhenTheyAreKyberliftTestFiles(t *testing.T) {
	const body = GeneratedMarker + " (recipe x). DO NOT EDIT.\npackage p\nimport \"crypto/rsa\"\nfunc f() { rsa.SignPSS(nil, nil, 0, nil, nil) }\n"
	root := t.TempDir()
	write(t, filepath.Join(root, "kyberlift_pq_readiness_test.go"), body)
	write(t, filepath.Join(root, "kyberlift_prod.go"), body) // not a test file: scanned
	write(t, filepath.Join(root, "other_test.go"), body)     // not a kyberlift_ file: scanned
	rep, err := scan(root, options{maxFileSize: 1 << 20, maxFiles: 10})
	if err != nil {
		t.Fatal(err)
	}
	if rep.FilesScanned != 2 || len(rep.Findings) != 2 || len(rep.SkippedFiles) != 1 ||
		rep.SkippedFiles[0].Reason != "test harness generated by Kyberlift" {
		t.Fatalf("scanned=%d findings=%d skipped=%+v", rep.FilesScanned, len(rep.Findings), rep.SkippedFiles)
	}
}

func TestSSHKeyExchangeAttributes(t *testing.T) {
	src := func(v string) []byte {
		return []byte("package p\nimport \"golang.org/x/crypto/ssh\"\nvar names []string\nvar c = ssh.Config{KeyExchanges: " + v + "}\n")
	}
	hybrid := analyzeSource("x.go", src(`[]string{"mlkem768x25519-sha256", "curve25519-sha256"}`)).Findings[0]
	if hybrid.Attributes["hybrid_listed"] != true || hybrid.Attributes["classical_listed"] != true || hybrid.Confidence != "HIGH" {
		t.Fatalf("hybrid list: %+v", hybrid.Attributes)
	}
	classical := analyzeSource("x.go", src(`[]string{"ecdh-sha2-nistp256"}`)).Findings[0]
	if classical.Attributes["hybrid_listed"] != false {
		t.Fatalf("classical list: %+v", classical.Attributes)
	}
	dynamic := analyzeSource("x.go", src("names")).Findings[0]
	if dynamic.Attributes["key_exchanges_unresolved"] != true || dynamic.Confidence != "LOW" {
		t.Fatalf("dynamic list: %+v %s", dynamic.Attributes, dynamic.Confidence)
	}
}

func TestTypesDeclaredInAnotherFileOfThePackage(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("app/keys.go", "package app\nimport r \"crypto/rsa\"\ntype Vault struct{ signing *r.PrivateKey }\n")
	write("app/sign.go", "package app\nfunc (v Vault) Sign(d []byte) { v.signing.Sign(nil, d, nil) }\n")
	// Same struct name in another directory, with a field that is not a key: facts must not leak across.
	write("other/keys.go", "package other\ntype local struct{}\nfunc (local) Sign(a, b, c any) {}\ntype Vault struct{ signing local }\n")
	write("other/sign.go", "package other\nfunc (v Vault) Sign(d []byte) { v.signing.Sign(nil, d, nil) }\n")
	rep, err := scan(dir, options{maxFileSize: 1 << 20, maxFiles: 100})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range rep.Findings {
		if f.RuleID != "go-import-only" {
			got = append(got, f.FilePath+":"+f.RuleID)
		}
	}
	if strings.Join(got, ",") != "app/sign.go:go-rsa-sign" {
		t.Fatalf("findings = %v", got)
	}
}

func TestStructFieldsAcrossPackagesOfOneModule(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/m // comment\n\ngo 1.24\n")
	write("keys/vault.go", "package keys\nimport \"crypto/rsa\"\ntype Vault struct{ Signing *rsa.PrivateKey; inner *rsa.PrivateKey }\n")
	write("app/sign.go", "package app\nimport \"example.test/m/keys\"\nfunc F(v *keys.Vault) { v.Signing.Sign(nil, nil, nil) }\n")
	// An unexported field cannot be reached from another package.
	write("app/hidden.go", "package app\nimport \"example.test/m/keys\"\nfunc G(v keys.Vault) { v.inner.Sign(nil, nil, nil) }\n")
	// A package of another module with the same tail is not the same package.
	write("other/go.mod", "module example.test/other\n\ngo 1.24\n")
	write("other/keys/vault.go", "package keys\ntype s struct{}\nfunc (s) Sign(a, b, c any) {}\ntype Vault struct{ Signing s }\n")
	write("other/app/sign.go", "package app\nimport \"example.test/other/keys\"\nfunc F(v *keys.Vault) { v.Signing.Sign(nil, nil, nil) }\n")
	rep, err := scan(dir, options{maxFileSize: 1 << 20, maxFiles: 100})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range rep.Findings {
		if f.RuleID != "go-import-only" {
			got = append(got, f.FilePath+":"+f.RuleID)
		}
	}
	if strings.Join(got, ",") != "app/sign.go:go-rsa-sign" {
		t.Fatalf("findings = %v", got)
	}
}
