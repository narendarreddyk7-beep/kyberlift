package main

import (
	"go/format"
	"strings"
	"testing"
)

const multiLine = `package tlsconf

import "crypto/tls"

func ServerConfig(cert tls.Certificate, name string) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
}
`

func mustChange(t *testing.T, src string, line, col int) RewriteResult {
	t.Helper()
	res := rewriteTLSGroups("x.go", []byte(src), line, col)
	if res.Status != "changed" {
		t.Fatalf("status=%s detail=%s", res.Status, res.Detail)
	}
	return res
}

func TestRewriteMultiLineList(t *testing.T) {
	res := mustChange(t, multiLine, 8, 3)
	want := strings.Replace(multiLine, "\t\t\ttls.X25519,\n", "\t\t\ttls.X25519MLKEM768,\n\t\t\ttls.X25519,\n", 1)
	if res.Content != want || res.MinimalContent != want {
		t.Fatalf("unexpected content:\n%s", res.Content)
	}
	if strings.Join(res.GroupsBefore, ",") != "X25519,P-256" || strings.Join(res.GroupsAfter, ",") != "X25519MLKEM768,X25519,P-256" {
		t.Fatalf("groups: %v -> %v", res.GroupsBefore, res.GroupsAfter)
	}
	if res.TargetStartLine != 8 || res.TargetEndLine != 11 || !res.Formatted || res.RealignedLines != 0 || res.Inserted != "tls.X25519MLKEM768" {
		t.Fatalf("metadata: %+v", res)
	}
}

func TestRewriteIsIdempotent(t *testing.T) {
	first := mustChange(t, multiLine, 8, 3)
	second := rewriteTLSGroups("x.go", []byte(first.Content), 8, 3)
	if second.Status != "unchanged" || second.Content != "" {
		t.Fatalf("second run: %+v", second)
	}
}

func TestRewriteSingleLineAliasAndAssignment(t *testing.T) {
	src := "package p\n\nimport secure \"crypto/tls\"\n\nfunc f(c *secure.Config) {\n\tc.CurvePreferences = []secure.CurveID{secure.CurveP384}\n}\n"
	res := mustChange(t, src, 6, 2)
	if !strings.Contains(res.Content, "[]secure.CurveID{secure.X25519MLKEM768, secure.CurveP384}") {
		t.Fatalf("%s", res.Content)
	}
	if strings.Count(res.Content, "\n") != strings.Count(src, "\n") || res.TargetStartLine != 6 || res.TargetEndLine != 6 {
		t.Fatalf("line accounting: %+v", res)
	}
}

func TestRewriteKeepsFormattedFilesFormattedAndCountsRealignment(t *testing.T) {
	src := "package p\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{\n\tMinVersion:       tls.VersionTLS13,          // a\n\tCurvePreferences: []tls.CurveID{tls.X25519}, // b\n}\n"
	if formatted, _ := format.Source([]byte(src)); string(formatted) != src {
		t.Fatalf("test input must be gofmt-formatted:\n%s", formatted)
	}
	res := mustChange(t, src, 7, 2)
	again, _ := format.Source([]byte(res.Content))
	if string(again) != res.Content || !res.Formatted {
		t.Fatal("patched file is not gofmt-clean")
	}
	// The neighbouring comment moves right to stay aligned: whitespace only.
	if res.RealignedLines != 1 || res.Content == res.MinimalContent {
		t.Fatalf("realigned=%d", res.RealignedLines)
	}
	if string(stripSpace([]byte(res.Content))) != string(stripSpace([]byte(res.MinimalContent))) {
		t.Fatal("formatting changed more than whitespace")
	}
}

func TestRewriteDoesNotReformatUnformattedFiles(t *testing.T) {
	src := "package p\n\nimport \"crypto/tls\"\n\nvar   c = &tls.Config{CurvePreferences: []tls.CurveID{ tls.X25519 }}\nvar   untouched   =   1\n"
	res := mustChange(t, src, 5, 23)
	want := strings.Replace(src, "{ tls.X25519 }", "{ tls.X25519MLKEM768, tls.X25519 }", 1)
	if res.Content != want || res.Formatted || res.RealignedLines != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestRewritePreservesCRLFLineEndings(t *testing.T) {
	src := strings.ReplaceAll(multiLine, "\n", "\r\n")
	res := mustChange(t, src, 8, 3)
	if strings.Contains(strings.ReplaceAll(res.Content, "\r\n", ""), "\n") || strings.Count(res.Content, "\r\n") != strings.Count(src, "\r\n")+1 {
		t.Fatal("line endings were not preserved")
	}
	if !strings.Contains(res.Content, "\t\t\ttls.X25519MLKEM768,\r\n\t\t\ttls.X25519,\r\n") || res.Formatted {
		t.Fatalf("%q", res.Content)
	}
}

func TestRewriteInlineWhenElementDoesNotStartItsLine(t *testing.T) {
	src := "package p\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{\n\t/* fast */ tls.X25519,\n}}\n"
	res := mustChange(t, src, 5, 21)
	if !strings.Contains(res.Content, "/* fast */ tls.X25519MLKEM768, tls.X25519,") {
		t.Fatalf("%s", res.Content)
	}
}

func TestRewriteRefusals(t *testing.T) {
	const head = "package p\nimport \"crypto/tls\"\n"
	cases := map[string]struct {
		src       string
		line, col int
		status    string
	}{
		"wrong position":     {multiLine, 9, 4, "refused"},
		"numeric element":    {head + "var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, 4588}}\n", 3, 21, "refused"},
		"non-literal value":  {head + "var c = &tls.Config{CurvePreferences: g()}\n", 3, 21, "refused"},
		"empty list":         {head + "var c = &tls.Config{CurvePreferences: []tls.CurveID{}}\n", 3, 21, "refused"},
		"keyed elements":     {head + "var c = &tls.Config{CurvePreferences: []tls.CurveID{0: tls.X25519}}\n", 3, 21, "refused"},
		"fixed-size array":   {head + "var c = &other{CurvePreferences: [1]tls.CurveID{tls.X25519}}\n", 3, 16, "refused"},
		"not a tls.Config":   {head + "var c = &other{CurvePreferences: []tls.CurveID{tls.X25519}}\n", 3, 16, "refused"},
		"not crypto/tls":     {"package p\nimport tls \"example.test/tls\"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n", 3, 21, "refused"},
		"syntax error":       {"package p\nfunc broken( {\n", 1, 1, "refused"},
		"already hybrid":     {head + "var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n", 3, 21, "unchanged"},
		"already go1.26 pq":  {head + "var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}}\n", 3, 21, "unchanged"},
		"superseded literal": {head + "func f() *tls.Config {\n\tc := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n\tc.CurvePreferences = nil\n\treturn c\n}\n", 4, 19, "refused"},
	}
	for name, tc := range cases {
		res := rewriteTLSGroups("x.go", []byte(tc.src), tc.line, tc.col)
		if res.Status != tc.status || res.Content != "" {
			t.Errorf("%s: status=%s detail=%s", name, res.Status, res.Detail)
		}
	}
}

func TestCheckFormat(t *testing.T) {
	if r := checkFormat([]byte("package p\n")); !r.Parses || !r.Formatted {
		t.Fatalf("%+v", r)
	}
	if r := checkFormat([]byte("package   p\n")); !r.Parses || r.Formatted {
		t.Fatalf("%+v", r)
	}
	if r := checkFormat([]byte("package p\nfunc (\n")); r.Parses || r.Formatted || r.Detail == "" {
		t.Fatalf("%+v", r)
	}
}
