package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"strings"
)

// hybridGroup is the crypto/tls constant the TLS recipe adds. It exists from
// Go 1.24, the minimum go line the recipe's preconditions require.
const hybridGroup = "X25519MLKEM768"

// RewriteResult is what rewrite-tls-groups prints. The patched text is
// returned to the caller; this program never writes a file.
type RewriteResult struct {
	Status          string   `json:"status"` // changed | unchanged | refused
	Detail          string   `json:"detail"`
	Content         string   `json:"content,omitempty"`         // final text
	MinimalContent  string   `json:"minimal_content,omitempty"` // text with only the insertion, before formatting
	Inserted        string   `json:"inserted,omitempty"`
	GroupsBefore    []string `json:"groups_before"` // display names, source order
	GroupsAfter     []string `json:"groups_after"`
	TargetStartLine int      `json:"target_start_line"` // line range of the CurvePreferences node in the input
	TargetEndLine   int      `json:"target_end_line"`
	Formatted       bool     `json:"formatted"`       // input was gofmt-formatted, so the output is too
	RealignedLines  int      `json:"realigned_lines"` // lines whose whitespace alone changed through formatting
}

// FormatResult is what check-format prints.
type FormatResult struct {
	Parses    bool   `json:"parses"`
	Formatted bool   `json:"formatted"`
	Detail    string `json:"detail"`
}

func checkFormat(src []byte) FormatResult {
	out, err := format.Source(src)
	if err != nil {
		return FormatResult{Detail: firstLine(err.Error())}
	}
	if !bytes.Equal(out, src) {
		return FormatResult{Parses: true, Detail: "not in gofmt format"}
	}
	return FormatResult{Parses: true, Formatted: true, Detail: "parses and is in gofmt format"}
}

func refused(format string, args ...any) RewriteResult {
	return RewriteResult{Status: "refused", Detail: fmt.Sprintf(format, args...), GroupsBefore: []string{}, GroupsAfter: []string{}}
}

// rewriteTLSGroups inserts the hybrid group as the first element of the
// CurvePreferences list whose key (in a tls.Config literal) or assignment
// statement starts at line:column.
//
// It re-validates the recipe's syntactic precondition itself (a literal
// []tls.CurveID made only of classical crypto/tls constants) and changes
// nothing else: the edit is one insertion. When the input was already in
// gofmt format the result is formatted too, and that formatting is accepted
// only if it differs from the minimal edit in whitespace alone.
func rewriteTLSGroups(rel string, src []byte, line, column int) (res RewriteResult) {
	defer func() {
		if r := recover(); r != nil {
			res = refused("internal error: %v", r)
		}
	}()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.ParseComments)
	if err != nil {
		return refused("file does not parse: %s", firstLine(err.Error()))
	}
	c := newFileCtx(fset, rel, src, f, false, newPkgFacts())

	at := func(n ast.Node) bool {
		p := fset.Position(n.Pos())
		return p.Line == line && p.Column == column
	}
	var target ast.Node
	var value ast.Expr
	ast.Inspect(f, func(n ast.Node) bool {
		if target != nil {
			return false
		}
		switch x := n.(type) {
		case *ast.CompositeLit:
			if x.Type == nil || !c.isTLSType(x.Type, "Config") {
				break
			}
			for _, el := range x.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok || !at(kv) {
					continue
				}
				if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "CurvePreferences" {
					target, value = kv, kv.Value
				}
			}
		case *ast.AssignStmt:
			if !at(x) || len(x.Lhs) != len(x.Rhs) {
				break
			}
			for i, lhs := range x.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "CurvePreferences" {
					target, value = x, x.Rhs[i]
				}
			}
		}
		return target == nil
	})
	if target == nil {
		return refused("no CurvePreferences entry of a tls.Config starts at %d:%d", line, column)
	}
	res.TargetStartLine, res.TargetEndLine = line, fset.Position(target.End()).Line

	lit, ok := value.(*ast.CompositeLit)
	if !ok {
		return refused("CurvePreferences is not a literal list")
	}
	arr, ok := lit.Type.(*ast.ArrayType)
	if !ok || arr.Len != nil || !c.isTLSType(arr.Elt, "CurveID") {
		return refused("CurvePreferences literal is not of type []tls.CurveID")
	}
	g := c.analyzeGroups(lit)
	res.GroupsBefore, res.GroupsAfter = append([]string{}, g.names...), []string{}
	switch {
	case len(lit.Elts) == 0:
		return refused("the list is empty (Go default groups apply)")
	case g.keyed:
		return refused("the list uses index: value elements")
	case len(g.unresolved) > 0:
		return refused("the list contains elements that are not crypto/tls group constants")
	case g.hybrid || g.purePQ:
		res.Status, res.Detail = "unchanged", "the list already contains a post-quantum group"
		res.GroupsAfter = res.GroupsBefore
		return res
	}

	first := lit.Elts[0]
	alias := first.(*ast.SelectorExpr).X.(*ast.Ident).Name
	element := alias + "." + hybridGroup
	firstPos, bracePos := fset.Position(first.Pos()), fset.Position(lit.Lbrace)
	offset, insert := firstPos.Offset, element+", "
	if firstPos.Line != bracePos.Line {
		lineStart := firstPos.Offset - (firstPos.Column - 1)
		indent := src[lineStart:firstPos.Offset]
		if len(bytes.TrimSpace(indent)) == 0 {
			// One element per line: add a line with the same indentation and line ending.
			newline := "\n"
			if lineStart >= 2 && src[lineStart-2] == '\r' {
				newline = "\r\n"
			}
			offset, insert = lineStart, string(indent)+element+","+newline
		}
	}
	minimal := make([]byte, 0, len(src)+len(insert))
	minimal = append(minimal, src[:offset]...)
	minimal = append(minimal, insert...)
	minimal = append(minimal, src[offset:]...)
	if _, err := parser.ParseFile(token.NewFileSet(), rel, minimal, parser.ParseComments); err != nil {
		return refused("patched source does not parse: %s", firstLine(err.Error()))
	}

	out := minimal
	if orig, err := format.Source(src); err == nil && bytes.Equal(orig, src) {
		formatted, ferr := format.Source(minimal)
		if ferr != nil {
			return refused("patched source cannot be formatted: %s", firstLine(ferr.Error()))
		}
		if !bytes.Equal(stripSpace(formatted), stripSpace(minimal)) || bytes.Count(formatted, []byte("\n")) != bytes.Count(minimal, []byte("\n")) {
			return refused("formatting the patched source would change more than whitespace")
		}
		a, b := bytes.Split(minimal, []byte("\n")), bytes.Split(formatted, []byte("\n"))
		for i := range a {
			if !bytes.Equal(a[i], b[i]) {
				res.RealignedLines++
			}
		}
		res.Formatted, out = true, formatted
	}

	// Post-condition: the same location must now be an explicit post-quantum
	// list consisting of the hybrid group followed by the original groups.
	want := append([]string{hybridGroup}, g.names...)
	for _, fd := range analyzeSource(rel, out).Findings {
		if fd.StartLine == line && fd.StartColumn == column && fd.RuleID == "go-tls-explicit-pq-groups" {
			if got, ok := fd.Attributes["curve_preferences"].([]string); ok && strings.Join(got, ",") == strings.Join(want, ",") {
				res.GroupsAfter = got
			}
		}
	}
	if len(res.GroupsAfter) == 0 {
		return refused("internal check failed: the patched list is not %s", strings.Join(want, ", "))
	}
	res.Status, res.Detail = "changed", "inserted "+element+" as the first CurvePreferences element"
	res.Content, res.MinimalContent, res.Inserted = string(out), string(minimal), element
	return res
}

func stripSpace(b []byte) []byte {
	return bytes.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r':
			return -1
		}
		return r
	}, b)
}
