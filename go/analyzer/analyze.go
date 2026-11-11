package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Finding is one raw, language-analyzer-level observation. The Python layer
// adds identifiers, risk policy and explanations (see docs/api/).
type Finding struct {
	RuleID        string         `json:"rule_id"`
	FilePath      string         `json:"file_path"`
	StartLine     int            `json:"start_line"`
	EndLine       int            `json:"end_line"`
	StartColumn   int            `json:"start_column"`
	Algorithm     string         `json:"algorithm"`
	Purpose       string         `json:"cryptographic_purpose"`
	Library       string         `json:"library"`
	Symbol        string         `json:"symbol"`
	Operation     string         `json:"operation,omitempty"`
	DetectionKind string         `json:"detection_kind"`
	EvidenceType  string         `json:"evidence_type"`
	Snippet       string         `json:"snippet"`
	Confidence    string         `json:"confidence"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	Assumptions   []string       `json:"assumptions"`
	InTestFile    bool           `json:"in_test_file"`
}

type DebugDirective struct {
	FilePath string `json:"file_path"`
	Line     int    `json:"line"`
	Setting  string `json:"setting"`
}

type fileResult struct {
	Findings   []Finding
	Directives []DebugDirective
	ParseError string
}

const maxSnippetLines = 12

type fileCtx struct {
	fset     *token.FileSet
	rel      string
	lines    []string
	imports  map[string]string // local name -> import path
	hasPath  map[string]bool
	usedPath map[string]bool // import path referenced via selector
	hitPath  map[string]bool // import path produced a finding
	handled  map[ast.Node]bool
	partial  bool
	out      []Finding
}

// analyzeSource parses one Go file and returns raw findings. It never
// panics on malformed input: syntax errors are reported and whatever AST
// the parser recovered is still analysed (flagged partial_parse).
func analyzeSource(rel string, src []byte) (res fileResult) {
	defer func() {
		if r := recover(); r != nil {
			res.ParseError = fmt.Sprintf("internal analyzer error: %v", r)
		}
	}()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.ParseComments)
	if err != nil {
		res.ParseError = firstLine(err.Error())
	}
	if f == nil {
		return res
	}
	c := &fileCtx{
		fset:     fset,
		rel:      rel,
		lines:    strings.Split(string(src), "\n"),
		imports:  map[string]string{},
		hasPath:  map[string]bool{},
		usedPath: map[string]bool{},
		hitPath:  map[string]bool{},
		handled:  map[ast.Node]bool{},
		partial:  err != nil,
	}
	type imp struct {
		path string
		spec *ast.ImportSpec
	}
	var imps []imp
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		p, uerr := strconv.Unquote(spec.Path.Value)
		if uerr != nil || p == "" {
			continue
		}
		imps = append(imps, imp{p, spec})
		c.hasPath[p] = true
		name := defaultImportName(p)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name != "_" && name != "." {
			c.imports[name] = p
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			c.visitCall(x)
		case *ast.SelectorExpr:
			c.visitSelector(x)
		case *ast.CompositeLit:
			c.visitCompositeLit(x)
		case *ast.AssignStmt:
			c.visitAssign(x)
		}
		return true
	})

	// Imports of watched crypto packages that produced no finding are
	// recorded as unconfirmed IMPORT_ONLY notes, never as confirmed usage.
	for _, im := range imps {
		alg, ok := watchedAlgorithm(im.path)
		if !ok || c.hitPath[im.path] {
			continue
		}
		note := "Package is imported but no supported cryptographic operation was detected in this file."
		if c.usedPath[im.path] {
			note = "Package is imported and referenced (for example for types), but no supported cryptographic operation was detected in this file."
		}
		if im.spec.Name != nil && im.spec.Name.Name == "." {
			note = "Dot-import: unqualified calls into this package are not resolved by the scanner."
		}
		start := fset.Position(im.spec.Pos())
		c.out = append(c.out, Finding{
			RuleID: "go-import-only", FilePath: rel,
			StartLine: start.Line, EndLine: start.Line, StartColumn: start.Column,
			Algorithm: alg, Purpose: PurposeUnknown, Library: im.path, Symbol: im.path,
			DetectionKind: KindImportOnly, EvidenceType: "IMPORT_DECL",
			Snippet: c.snippet(start.Line, start.Line), Confidence: "LOW",
			Assumptions: []string{note},
		})
	}

	for _, cg := range f.Comments {
		for _, cm := range cg.List {
			if strings.HasPrefix(cm.Text, "//go:debug ") {
				res.Directives = append(res.Directives, DebugDirective{
					FilePath: rel, Line: fset.Position(cm.Pos()).Line,
					Setting: strings.TrimSpace(strings.TrimPrefix(cm.Text, "//go:debug ")),
				})
			}
		}
	}

	inTest := strings.HasSuffix(rel, "_test.go")
	for i := range c.out {
		c.out[i].InTestFile = inTest
		if c.out[i].Assumptions == nil {
			c.out[i].Assumptions = []string{}
		}
		if c.partial {
			if c.out[i].Attributes == nil {
				c.out[i].Attributes = map[string]any{}
			}
			c.out[i].Attributes["partial_parse"] = true
			c.out[i].Assumptions = append(c.out[i].Assumptions,
				"File has syntax errors; the finding comes from a partially recovered AST.")
		}
	}
	sort.SliceStable(c.out, func(i, j int) bool {
		a, b := c.out[i], c.out[j]
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.StartColumn != b.StartColumn {
			return a.StartColumn < b.StartColumn
		}
		return a.RuleID < b.RuleID
	})
	res.Findings = c.out
	return res
}

// pkgOf resolves `x` in `x.Sel` to an import path when x is a package
// name declared by this file's imports and not shadowed by a local object.
func (c *fileCtx) pkgOf(e ast.Expr) (string, bool) {
	id, ok := e.(*ast.Ident)
	if !ok || id.Obj != nil {
		return "", false
	}
	p, ok := c.imports[id.Name]
	return p, ok
}

func (c *fileCtx) lookup(pkg, sym string) (rule, bool) {
	if m, ok := symbolRules[pkg]; ok {
		if r, ok := m[sym]; ok {
			return r, true
		}
	}
	return rule{}, false
}

func (c *fileCtx) visitCall(call *ast.CallExpr) {
	fun := call.Fun
	for {
		p, ok := fun.(*ast.ParenExpr)
		if !ok {
			break
		}
		fun = p.X
	}
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	if pkg, ok := c.pkgOf(sel.X); ok {
		if r, ok := c.lookup(pkg, sel.Sel.Name); ok {
			c.handled[sel] = true
			c.emitSymbol(call, pkg, sel.Sel.Name, r, KindConfirmedCall, "AST_CALL", "HIGH", nil)
			return
		}
		if r, ok := packageRules[pkg]; ok && ast.IsExported(sel.Sel.Name) {
			c.handled[sel] = true
			r.Operation = sel.Sel.Name
			c.emitSymbol(call, pkg, sel.Sel.Name, r, KindConfirmedCall, "AST_CALL", "HIGH", nil)
		}
		return
	}
	// Method call on a value: heuristic only.
	for _, mr := range methodRules[sel.Sel.Name] {
		if !c.hasPath[mr.RequiresImport] {
			continue
		}
		c.emitSymbol(call, mr.RequiresImport, "(method)."+sel.Sel.Name, mr.rule,
			KindHeuristicMethod, "AST_METHOD_CALL", "MEDIUM",
			[]string{fmt.Sprintf("Receiver type is not resolved; matched method name %q in a file importing %s.", sel.Sel.Name, mr.RequiresImport)})
		return
	}
}

func (c *fileCtx) visitSelector(sel *ast.SelectorExpr) {
	pkg, ok := c.pkgOf(sel.X)
	if !ok {
		return
	}
	c.usedPath[pkg] = true
	if c.handled[sel] {
		return
	}
	r, ok := c.lookup(pkg, sel.Sel.Name)
	if !ok {
		return
	}
	var assumptions []string
	if r.ID != "go-x509-sigalg" {
		assumptions = []string{"Symbol is referenced but not called at this location; whether and where it executes is not determined."}
	}
	c.emitSymbol(sel, pkg, sel.Sel.Name, r, KindAPIReference, "AST_SELECTOR", "MEDIUM", assumptions)
}

func (c *fileCtx) emitSymbol(n ast.Node, pkg, sym string, r rule, kind, evType, conf string, assumptions []string) {
	start, end := c.fset.Position(n.Pos()), c.fset.Position(n.End())
	c.hitPath[pkg] = true
	c.out = append(c.out, Finding{
		RuleID: r.ID, FilePath: c.rel,
		StartLine: start.Line, EndLine: end.Line, StartColumn: start.Column,
		Algorithm: r.Algorithm, Purpose: r.Purpose, Library: pkg,
		Symbol: pkg + "." + sym, Operation: r.Operation,
		DetectionKind: kind, EvidenceType: evType,
		Snippet: c.snippet(start.Line, end.Line), Confidence: conf,
		Assumptions: assumptions,
	})
}

// ---- TLS configuration -------------------------------------------------

func (c *fileCtx) isTLSType(e ast.Expr, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	pkg, ok := c.pkgOf(sel.X)
	return ok && pkg == "crypto/tls"
}

type groupAnalysis struct {
	names      []string // resolved display names, source order
	unresolved []string // source text of elements that are not tls.<CurveID> constants
	hybrid     bool
	purePQ     bool
	classical  bool
}

func (c *fileCtx) analyzeGroups(lit *ast.CompositeLit) groupAnalysis {
	var g groupAnalysis
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			el = kv.Value
		}
		if sel, ok := el.(*ast.SelectorExpr); ok {
			if pkg, ok := c.pkgOf(sel.X); ok && pkg == "crypto/tls" {
				if grp, ok := tlsGroups[sel.Sel.Name]; ok {
					g.names = append(g.names, grp.Name)
					switch {
					case grp.Hybrid:
						g.hybrid = true
					case grp.PurePQ:
						g.purePQ = true
					default:
						g.classical = true
					}
					continue
				}
			}
		}
		g.unresolved = append(g.unresolved, c.exprText(el))
	}
	return g
}

func (c *fileCtx) visitCompositeLit(lit *ast.CompositeLit) {
	if lit.Type == nil || !c.isTLSType(lit.Type, "Config") {
		return
	}
	attrs := map[string]any{}
	var curveKV *ast.KeyValueExpr
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "CurvePreferences":
			curveKV = kv
		case "MinVersion", "MaxVersion":
			attrs[strings.ToLower(key.Name[:3])+"_version"] = c.exprText(kv.Value)
		}
	}
	if mv, ok := attrs["max_version"].(string); ok {
		switch strings.TrimPrefix(mv, c.tlsAlias()+".") {
		case "VersionTLS10", "VersionTLS11", "VersionTLS12", "VersionSSL30":
			attrs["max_version_below_tls13"] = true
		}
	}
	if curveKV == nil || isNilIdent(curveKV.Value) {
		c.emitTLS(lit, "go-tls-default-groups", "TLS key exchange (Go default groups)", "HIGH", "AST_COMPOSITE_LITERAL", attrs,
			[]string{"CurvePreferences is not set in this literal; a later assignment to the same value is reported separately if it is detected.",
				"The effective default group list depends on the Go toolchain, the go.mod go line and GODEBUG settings."})
		return
	}
	c.handled[curveKV] = true
	c.classifyGroups(curveKV, curveKV.Value, "AST_COMPOSITE_LITERAL", "HIGH", attrs)
}

func (c *fileCtx) visitAssign(as *ast.AssignStmt) {
	if !c.hasPath["crypto/tls"] || len(as.Lhs) != len(as.Rhs) {
		return
	}
	for i, lhs := range as.Lhs {
		sel, ok := lhs.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "CurvePreferences" {
			continue
		}
		conf := "MEDIUM"
		assumptions := []string{}
		if lit, ok := as.Rhs[i].(*ast.CompositeLit); ok {
			if arr, ok := lit.Type.(*ast.ArrayType); ok && c.isTLSType(arr.Elt, "CurveID") {
				conf = "HIGH"
			}
		}
		if conf != "HIGH" {
			assumptions = append(assumptions, "Receiver type is not resolved; assumed to be a crypto/tls.Config because the field is named CurvePreferences and the file imports crypto/tls.")
		}
		f := c.classifyGroups(as, as.Rhs[i], "AST_ASSIGNMENT", conf, map[string]any{})
		if f != nil {
			f.Assumptions = append(f.Assumptions, assumptions...)
		}
	}
}

// classifyGroups emits a TLS_CONFIGURATION finding for an explicit
// CurvePreferences value and returns a pointer to it.
func (c *fileCtx) classifyGroups(node ast.Node, value ast.Expr, evType, conf string, attrs map[string]any) *Finding {
	if isNilIdent(value) {
		return c.emitTLS(node, "go-tls-default-groups", "TLS key exchange (Go default groups)", conf, evType, attrs,
			[]string{"CurvePreferences is explicitly nil, which selects the Go default group list."})
	}
	lit, ok := value.(*ast.CompositeLit)
	if !ok {
		attrs["curve_preferences_expr"] = c.exprText(value)
		return c.emitTLS(node, "go-tls-unresolved-groups", "TLS key exchange (groups not statically resolved)", "LOW", evType, attrs,
			[]string{"CurvePreferences is set from an expression the scanner does not evaluate."})
	}
	g := c.analyzeGroups(lit)
	attrs["curve_preferences"] = g.names
	if len(lit.Elts) == 0 {
		return c.emitTLS(node, "go-tls-default-groups", "TLS key exchange (Go default groups)", conf, evType, attrs,
			[]string{"CurvePreferences is an empty list, which selects the Go default group list."})
	}
	if len(g.unresolved) > 0 {
		attrs["unresolved_elements"] = g.unresolved
		return c.emitTLS(node, "go-tls-unresolved-groups", "TLS key exchange (groups not statically resolved)", "LOW", evType, attrs,
			[]string{"One or more CurvePreferences elements are not crypto/tls CurveID constants and were not evaluated."})
	}
	alg := "TLS key exchange groups: " + strings.Join(g.names, ", ")
	if g.hybrid || g.purePQ {
		attrs["classical_fallback_listed"] = g.classical
		attrs["hybrid_listed"] = g.hybrid
		attrs["pure_pq_listed"] = g.purePQ
		return c.emitTLS(node, "go-tls-explicit-pq-groups", alg, conf, evType, attrs,
			[]string{"Listing a post-quantum group enables it locally; the negotiated group still depends on the remote peer."})
	}
	return c.emitTLS(node, "go-tls-explicit-classical-groups", alg, conf, evType, attrs, nil)
}

func (c *fileCtx) emitTLS(n ast.Node, id, alg, conf, evType string, attrs map[string]any, assumptions []string) *Finding {
	start, end := c.fset.Position(n.Pos()), c.fset.Position(n.End())
	c.hitPath["crypto/tls"] = true
	copied := map[string]any{}
	for k, v := range attrs {
		copied[k] = v
	}
	sym := "crypto/tls.Config"
	if id != "go-tls-default-groups" || evType == "AST_ASSIGNMENT" {
		sym = "crypto/tls.Config.CurvePreferences"
	}
	c.out = append(c.out, Finding{
		RuleID: id, FilePath: c.rel,
		StartLine: start.Line, EndLine: end.Line, StartColumn: start.Column,
		Algorithm: alg, Purpose: PurposeTLSConfiguration, Library: "crypto/tls",
		Symbol: sym, Operation: "key-exchange-group-selection",
		DetectionKind: KindConfiguration, EvidenceType: evType,
		Snippet: c.snippet(start.Line, end.Line), Confidence: conf,
		Attributes: copied, Assumptions: assumptions,
	})
	return &c.out[len(c.out)-1]
}

// ---- helpers -----------------------------------------------------------

func (c *fileCtx) tlsAlias() string {
	for name, p := range c.imports {
		if p == "crypto/tls" {
			return name
		}
	}
	return "tls"
}

func (c *fileCtx) exprText(e ast.Expr) string {
	start, end := c.fset.Position(e.Pos()), c.fset.Position(e.End())
	if start.Line != end.Line || start.Line < 1 || start.Line > len(c.lines) {
		return fmt.Sprintf("<expression at line %d>", start.Line)
	}
	line := c.lines[start.Line-1]
	if start.Column-1 > len(line) || end.Column-1 > len(line) || start.Column > end.Column {
		return fmt.Sprintf("<expression at line %d>", start.Line)
	}
	return line[start.Column-1 : end.Column-1]
}

func (c *fileCtx) snippet(start, end int) string {
	if start < 1 {
		start = 1
	}
	if end > len(c.lines) {
		end = len(c.lines)
	}
	truncated := false
	if end-start+1 > maxSnippetLines {
		end = start + maxSnippetLines - 1
		truncated = true
	}
	if start > end {
		return ""
	}
	parts := make([]string, 0, end-start+2)
	for _, l := range c.lines[start-1 : end] {
		l = strings.TrimRight(l, "\r")
		if len(l) > 240 {
			l = l[:240] + "…"
		}
		parts = append(parts, l)
	}
	if truncated {
		parts = append(parts, "… (truncated)")
	}
	return strings.Join(parts, "\n")
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

// defaultImportName approximates the package name for an import path
// (last element, skipping a major-version suffix such as /v2).
func defaultImportName(p string) string {
	base := path.Base(p)
	if len(base) > 1 && base[0] == 'v' {
		if _, err := strconv.Atoi(base[1:]); err == nil {
			base = path.Base(path.Dir(p))
		}
	}
	return base
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
