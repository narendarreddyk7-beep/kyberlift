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
		{"comment and string only", `package p
// rsa.GenerateKey(rand.Reader, 2048)
const s = "crypto/rsa rsa.SignPSS ecdsa.Sign"`, ""},
		{"import only", `package p
import _ "crypto/ecdsa"`, "go-import-only"},
		{"dot import is not resolved", `package p
import . "crypto/rsa"
func f() { SignPSS(nil, nil, 0, nil, nil) }`, "go-import-only"},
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
