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

// stmtPos locates a statement inside its statement list.
type stmtPos struct {
	parent ast.Node
	index  int
}

// litBinding records the variable a tls.Config literal is bound to.
type litBinding struct {
	obj  *ast.Object
	stmt ast.Stmt // statement that performs the binding; nil at package level
}

// fieldSet is an assignment `<variable>.<field> = <rhs>` for a tracked field.
type fieldSet struct {
	field string
	stmt  *ast.AssignStmt
	rhs   ast.Expr
}

type pkgVar struct {
	name    string
	pointer bool
}

type fileCtx struct {
	fset     *token.FileSet
	rel      string
	src      []byte
	lines    []string
	file     *ast.File
	imports  map[string]string // local name -> import path
	hasPath  map[string]bool
	usedPath map[string]bool // import path referenced via selector
	hitPath  map[string]bool // import path produced a finding
	handled  map[ast.Node]bool
	partial  bool
	out      []Finding

	// Intra-file facts about tls.Config values, filled by index().
	stmtAt    map[ast.Stmt]stmtPos
	specStmt  map[*ast.ValueSpec]ast.Stmt
	litBind   map[*ast.CompositeLit]litBinding
	objLits   map[*ast.Object][]*ast.CompositeLit
	objBinds  map[*ast.Object]int // how many times the variable is (re)bound
	fieldSets map[*ast.Object][]fieldSet
	pkgVars   map[*ast.CompositeLit]pkgVar
	curveVars map[*ast.Object]*ast.CompositeLit // var x = []tls.CurveID{...}
	curveOps  map[*ast.Object][]curveOp         // every binding of a local group list, in source order

	// Syntactic types of cryptographic key values (types.go).
	symType    map[*ast.Object]cryptoType
	symElem    map[*ast.Object]cryptoType   // slice, array, map or channel variable -> key type it holds
	symChan    map[*ast.Object]bool         // the symElem entry is a channel
	sshVar     map[*ast.Object]bool         // variable holding an x/crypto/ssh Config, ClientConfig or ServerConfig
	recvType   map[*ast.Object]string       // variable of a struct type of this package -> struct name
	elemStruct map[*ast.Object]string       // slice, array, map or channel variable -> struct it holds
	symArgs    map[*ast.Object][]ast.Expr   // variable of a generic struct type -> its type arguments
	funcVar    map[*ast.Object][]cryptoType // variable holding a function literal -> its declared results
	identType  map[*ast.Ident]cryptoType    // one use of a type-switch variable, in a case naming one key type
	facts      *pkgFacts                    // structs, aliases and function results of the whole package
	dotPaths   []string                     // dot-imported paths, in source order
}

func newFileCtx(fset *token.FileSet, rel string, src []byte, f *ast.File, partial bool, facts *pkgFacts) *fileCtx {
	c := &fileCtx{
		fset: fset, rel: rel, src: src, lines: strings.Split(string(src), "\n"), file: f, partial: partial,
		imports: map[string]string{}, hasPath: map[string]bool{}, usedPath: map[string]bool{},
		hitPath: map[string]bool{}, handled: map[ast.Node]bool{},
		stmtAt: map[ast.Stmt]stmtPos{}, specStmt: map[*ast.ValueSpec]ast.Stmt{},
		litBind: map[*ast.CompositeLit]litBinding{}, objLits: map[*ast.Object][]*ast.CompositeLit{},
		objBinds: map[*ast.Object]int{}, fieldSets: map[*ast.Object][]fieldSet{},
		pkgVars: map[*ast.CompositeLit]pkgVar{}, curveVars: map[*ast.Object]*ast.CompositeLit{},
		curveOps: map[*ast.Object][]curveOp{},
		symType:  map[*ast.Object]cryptoType{}, symElem: map[*ast.Object]cryptoType{},
		symChan: map[*ast.Object]bool{}, sshVar: map[*ast.Object]bool{},
		recvType: map[*ast.Object]string{}, facts: facts,
		elemStruct: map[*ast.Object]string{}, symArgs: map[*ast.Object][]ast.Expr{},
		funcVar: map[*ast.Object][]cryptoType{}, identType: map[*ast.Ident]cryptoType{},
	}
	c.imports, c.hasPath, c.dotPaths = importsOf(f)
	c.index()
	c.indexTypes()
	return c
}

// analyzeSource parses one Go file and returns raw findings. It never
// panics on malformed input: syntax errors are reported and whatever AST
// the parser recovered is still analysed (flagged partial_parse).
func analyzeSource(rel string, src []byte) fileResult {
	facts := newPkgFacts()
	facts.addFile(src)
	return analyzeInPackage(rel, src, facts)
}

// analyzeInPackage analyses one file with the type facts of its whole package.
func analyzeInPackage(rel string, src []byte, facts *pkgFacts) (res fileResult) {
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
	c := newFileCtx(fset, rel, src, f, err != nil, facts)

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
		case *ast.FuncDecl:
			c.visitCurveHelper(x)
		}
		return true
	})

	// Imports of watched crypto packages that produced no finding are
	// recorded as unconfirmed IMPORT_ONLY notes, never as confirmed usage.
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		p, uerr := strconv.Unquote(spec.Path.Value)
		if uerr != nil || p == "" {
			continue
		}
		alg, ok := watchedAlgorithm(p)
		if !ok || c.hitPath[p] {
			continue
		}
		note := "Package is imported but no supported cryptographic operation was detected in this file."
		if c.usedPath[p] {
			note = "Package is imported and referenced (for example for types), but no supported cryptographic operation was detected in this file."
		}
		if spec.Name != nil && spec.Name.Name == "." {
			note = "Dot-import: unqualified calls into this package are not resolved by the scanner."
		}
		start := fset.Position(spec.Pos())
		c.out = append(c.out, Finding{
			RuleID: "go-import-only", FilePath: rel,
			StartLine: start.Line, EndLine: start.Line, StartColumn: start.Column,
			Algorithm: alg, Purpose: PurposeUnknown, Library: p, Symbol: p,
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

// index collects, in one pass, the facts needed to relate a tls.Config
// literal to later assignments made through the variable it is bound to.
// Only identifiers resolved by the parser inside this file are tracked;
// aliases, struct fields and other files are not.
func (c *fileCtx) index() {
	for _, d := range c.file.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok || len(vs.Names) != len(vs.Values) {
				continue
			}
			for i, name := range vs.Names {
				if lit, ptr := c.tlsConfigLit(vs.Values[i]); lit != nil {
					c.pkgVars[lit] = pkgVar{name: name.Name, pointer: ptr}
				}
				if lit, ok := c.curveListLit(vs.Values[i]); ok && name.Obj != nil {
					c.curveVars[name.Obj] = lit
				}
			}
		}
	}
	bind := func(lit *ast.CompositeLit, obj *ast.Object, stmt ast.Stmt) {
		c.litBind[lit] = litBinding{obj: obj, stmt: stmt}
		c.objLits[obj] = append(c.objLits[obj], lit)
	}
	ast.Inspect(c.file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BlockStmt:
			for i, s := range x.List {
				c.stmtAt[s] = stmtPos{x, i}
			}
		case *ast.CaseClause:
			for i, s := range x.Body {
				c.stmtAt[s] = stmtPos{x, i}
			}
		case *ast.CommClause:
			for i, s := range x.Body {
				c.stmtAt[s] = stmtPos{x, i}
			}
		case *ast.DeclStmt:
			if gd, ok := x.Decl.(*ast.GenDecl); ok {
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						c.specStmt[vs] = x
					}
				}
			}
		case *ast.ValueSpec:
			if len(x.Values) == 0 && x.Type != nil && c.isCurveSlice(x.Type) {
				for _, name := range x.Names { // var groups []tls.CurveID: starts empty
					if name.Obj != nil {
						c.curveOps[name.Obj] = append(c.curveOps[name.Obj], curveOp{pos: x.Pos(), kind: curveStart})
					}
				}
			}
			for i, name := range x.Names {
				if name.Obj == nil || len(x.Values) == 0 {
					continue
				}
				if len(x.Names) == len(x.Values) {
					c.recordCurveOp(name.Obj, x.Values[i], x.Pos())
				}
				c.objBinds[name.Obj]++
				if len(x.Names) != len(x.Values) {
					continue
				}
				if lit, _ := c.tlsConfigLit(x.Values[i]); lit != nil {
					bind(lit, name.Obj, c.specStmt[x])
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				switch l := lhs.(type) {
				case *ast.Ident:
					if l.Obj == nil {
						continue
					}
					c.objBinds[l.Obj]++
					if len(x.Lhs) != len(x.Rhs) {
						c.curveOps[l.Obj] = append(c.curveOps[l.Obj], curveOp{pos: x.Pos(), kind: curveOther})
						continue
					}
					c.recordCurveOp(l.Obj, x.Rhs[i], x.Pos())
					if lit, _ := c.tlsConfigLit(x.Rhs[i]); lit != nil {
						bind(lit, l.Obj, x)
					}
				case *ast.SelectorExpr:
					id, ok := l.X.(*ast.Ident)
					if !ok || id.Obj == nil || len(x.Lhs) != len(x.Rhs) {
						continue
					}
					switch l.Sel.Name {
					case "CurvePreferences", "MaxVersion", "MinVersion":
						c.fieldSets[id.Obj] = append(c.fieldSets[id.Obj], fieldSet{l.Sel.Name, x, x.Rhs[i]})
					}
				}
			}
		}
		return true
	})
}

// tlsConfigLit returns e as a crypto/tls.Config composite literal, looking
// through parentheses and one address-of operator.
func (c *fileCtx) tlsConfigLit(e ast.Expr) (lit *ast.CompositeLit, pointer bool) {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
			continue
		case *ast.UnaryExpr:
			if x.Op == token.AND && !pointer {
				pointer, e = true, x.X
				continue
			}
		case *ast.CompositeLit:
			if x.Type != nil && c.isTLSType(x.Type, "Config") {
				return x, pointer
			}
		}
		return nil, false
	}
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
	if id, ok := fun.(*ast.Ident); ok {
		c.visitDotCall(call, id)
		return
	}
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	if pkg, ok := c.pkgOf(sel.X); ok {
		if pkg == "net/http" && httpTLSEntryPoints[sel.Sel.Name] {
			c.handled[sel] = true
			c.emitHTTPTLS(call, sel.Sel.Name)
			return
		}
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
	// Method call on a value whose type is written down somewhere in this file.
	if t, ok := c.exprType(sel.X); ok {
		if r, ok := methodOps[t][sel.Sel.Name]; ok {
			c.handled[sel] = true
			c.emitSymbol(call, t.Path, t.Name+"."+sel.Sel.Name, r, KindConfirmedCall, "AST_METHOD_CALL", "HIGH",
				[]string{fmt.Sprintf("Receiver type %s.%s is read from a declaration in this package; the method is resolved from it, not from the method name alone.", t.Path, t.Name)})
			return
		}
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

// visitDotCall resolves a bare call such as GenerateKey(...) against the
// file's dot-imports. An identifier declared in this file is never resolved
// this way, so a local function of the same name is not mistaken for crypto.
func (c *fileCtx) visitDotCall(call *ast.CallExpr, id *ast.Ident) {
	if id.Obj != nil {
		return
	}
	for _, p := range c.dotPaths {
		r, ok := c.lookup(p, id.Name)
		if !ok {
			continue
		}
		c.emitSymbol(call, p, id.Name, r, KindConfirmedCall, "AST_CALL", "MEDIUM",
			[]string{fmt.Sprintf("Resolved through the dot-import of %s, which is not qualified at the call site.", p)})
		return
	}
}

func (c *fileCtx) visitSelector(sel *ast.SelectorExpr) {
	pkg, ok := c.pkgOf(sel.X)
	if !ok {
		c.visitMethodValue(sel)
		return
	}
	c.usedPath[pkg] = true
	if c.handled[sel] {
		return
	}
	if pkg == "crypto/tls" {
		if kex, auth, ok := tls12Suite(sel.Sel.Name); ok {
			c.emitCipherSuite(sel, kex, auth)
			return
		}
	}
	if isJWTLibrary(pkg) {
		if r, ok := jwtSigningMethods[sel.Sel.Name]; ok {
			c.emitSymbol(sel, pkg, sel.Sel.Name, r, KindAPIReference, "AST_SELECTOR", "HIGH",
				[]string{"The signing method constant names the algorithm; the signing itself happens inside the library."})
			return
		}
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

// emitHTTPTLS records a net/http call that serves TLS without any tls.Config.
// These entry points take no configuration at all, so the connection always
// uses Go's default key exchange groups for the module's go line.
func (c *fileCtx) emitHTTPTLS(call *ast.CallExpr, fn string) {
	start, end := c.fset.Position(call.Pos()), c.fset.Position(call.End())
	c.hitPath["net/http"] = true
	c.out = append(c.out, Finding{
		RuleID: "go-tls-default-groups", FilePath: c.rel,
		StartLine: start.Line, EndLine: end.Line, StartColumn: start.Column,
		Algorithm: "TLS key exchange (Go default groups)", Purpose: PurposeTLSConfiguration,
		Library: "net/http", Symbol: "net/http." + fn, Operation: "key-exchange-group-selection",
		DetectionKind: KindConfiguration, EvidenceType: "AST_CALL",
		Snippet: c.snippet(start.Line, end.Line), Confidence: "HIGH",
		Attributes:  map[string]any{"via": "net/http", "entry_point": "net/http." + fn},
		Assumptions: []string{"This entry point takes no tls.Config, so the default key exchange groups of the Go release that builds it apply."},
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

// curveListLit matches a []tls.CurveID{...} literal, the value a
// CurvePreferences variable is usually declared with.
func (c *fileCtx) curveListLit(e ast.Expr) (*ast.CompositeLit, bool) {
	lit, ok := unparen(e).(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	arr, ok := lit.Type.(*ast.ArrayType)
	if !ok || arr.Len != nil || !c.isTLSType(arr.Elt, "CurveID") {
		return nil, false
	}
	return lit, true
}

type groupAnalysis struct {
	names      []string // resolved display names, source order
	unresolved []string // source text of elements that are not tls.<CurveID> constants
	keyed      bool     // the literal uses index: value elements
	hybrid     bool
	purePQ     bool
	classical  bool
}

func (c *fileCtx) analyzeGroups(lit *ast.CompositeLit) groupAnalysis {
	var g groupAnalysis
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			g.keyed = true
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

// tlsVersion evaluates a MinVersion/MaxVersion expression: a crypto/tls
// VersionXXX constant or an integer literal. Anything else is unresolved.
func (c *fileCtx) tlsVersion(e ast.Expr) (uint16, bool) {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return c.tlsVersion(x.X)
	case *ast.SelectorExpr:
		if pkg, ok := c.pkgOf(x.X); ok && pkg == "crypto/tls" {
			switch x.Sel.Name {
			case "VersionSSL30":
				return 0x0300, true
			case "VersionTLS10":
				return 0x0301, true
			case "VersionTLS11":
				return 0x0302, true
			case "VersionTLS12":
				return 0x0303, true
			case "VersionTLS13":
				return 0x0304, true
			}
		}
	case *ast.BasicLit:
		if x.Kind == token.INT {
			if v, err := strconv.ParseUint(x.Value, 0, 16); err == nil {
				return uint16(v), true
			}
		}
	}
	return 0, false
}

func literalFields(lit *ast.CompositeLit) []string {
	keys := []string{}
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				keys = append(keys, key.Name)
			}
		}
	}
	return keys
}

// versionAttrs records MinVersion/MaxVersion as set in the literal and as
// assigned later through the variable obj (either may be nil). It reports
// whether some MaxVersion value could not be evaluated.
func (c *fileCtx) versionAttrs(lit *ast.CompositeLit, obj *ast.Object, attrs map[string]any) (unresolved bool) {
	var maxes []ast.Expr
	note := func(field string, value ast.Expr) {
		switch field {
		case "MinVersion":
			attrs["min_version"] = c.exprText(value)
		case "MaxVersion":
			attrs["max_version"] = c.exprText(value)
			maxes = append(maxes, value)
		}
	}
	if lit != nil {
		for _, el := range lit.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.Ident); ok {
					note(key.Name, kv.Value)
				}
			}
		}
	}
	if obj != nil {
		for _, fs := range c.fieldSets[obj] {
			note(fs.field, fs.rhs)
		}
	}
	for _, m := range maxes {
		v, ok := c.tlsVersion(m)
		if !ok {
			unresolved = true
			continue
		}
		// 0 means "no maximum"; any cap below TLS 1.3 rules out hybrid groups.
		if v != 0 && v < 0x0304 {
			attrs["max_version_below_tls13"] = true
			attrs["max_version"] = c.exprText(m)
		}
	}
	if unresolved {
		attrs["max_version_unresolved"] = true
	}
	return unresolved
}

// soleBinding returns the variable a literal is bound to when that variable
// is bound exactly once in this file, so later field assignments through it
// can be attributed to this literal.
func (c *fileCtx) soleBinding(lit *ast.CompositeLit) (litBinding, bool) {
	b, ok := c.litBind[lit]
	if !ok || c.objBinds[b.obj] != 1 || len(c.objLits[b.obj]) != 1 {
		return litBinding{}, false
	}
	return b, true
}

// runsAfter reports whether stmt b is a later statement of the same
// statement list as a, i.e. it executes whenever control continues past a.
func (c *fileCtx) runsAfter(a, b ast.Stmt) bool {
	if a == nil || b == nil {
		return false
	}
	pa, ok1 := c.stmtAt[a]
	pb, ok2 := c.stmtAt[b]
	return ok1 && ok2 && pa.parent == pb.parent && pb.index > pa.index
}

func (c *fileCtx) visitCompositeLit(lit *ast.CompositeLit) {
	if c.visitSuiteTable(lit) {
		return
	}
	if lit.Type != nil && c.isSSHConfig(lit.Type) {
		c.visitSSHConfig(lit)
		return
	}
	if lit.Type == nil || !c.isTLSType(lit.Type, "Config") {
		return
	}
	attrs := map[string]any{"literal_fields": literalFields(lit)}
	var curveKV *ast.KeyValueExpr
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "CurvePreferences" {
				curveKV = kv
			}
		}
	}
	binding, bound := c.soleBinding(lit)
	var obj *ast.Object
	if bound {
		obj = binding.obj
	}
	attrs["max_version_resolved"] = !c.versionAttrs(lit, obj, attrs)
	c.bindingAttrs(lit, lit, attrs)

	// Assignments to <variable>.CurvePreferences replace whatever the literal says.
	var assumptions []string
	if bound {
		var lines []int
		for _, fs := range c.fieldSets[obj] {
			if fs.field != "CurvePreferences" {
				continue
			}
			if c.runsAfter(binding.stmt, fs.stmt) {
				// Always executed after the literal: the assignment finding
				// describes the effective groups, so the literal adds nothing.
				return
			}
			lines = append(lines, c.fset.Position(fs.stmt.Pos()).Line)
		}
		if len(lines) > 0 {
			attrs["curve_preferences_assigned_lines"] = lines
			assumptions = append(assumptions, fmt.Sprintf(
				"CurvePreferences of this value is also assigned at line %s on some code paths (reported separately).", joinInts(lines)))
		}
	}

	if curveKV == nil || isNilIdent(curveKV.Value) {
		assumptions = append(assumptions,
			"The effective default group list depends on the Go toolchain, the go.mod go line and GODEBUG settings.")
		c.emitTLS(lit, "go-tls-default-groups", "TLS key exchange (Go default groups)", "HIGH", "AST_COMPOSITE_LITERAL", attrs, assumptions)
		return
	}
	c.handled[curveKV] = true
	if f := c.classifyGroups(curveKV, curveKV.Value, "AST_COMPOSITE_LITERAL", "HIGH", attrs); f != nil {
		f.Assumptions = append(f.Assumptions, assumptions...)
	}
}

// receiver describes what is known about x in `x.CurvePreferences = ...`.
type receiver struct {
	kind string // "literal", "declared-type" or "" (unresolved)
	lit  *ast.CompositeLit
	obj  *ast.Object
}

func (c *fileCtx) resolveReceiver(x ast.Expr) receiver {
	id, ok := x.(*ast.Ident)
	if !ok || id.Obj == nil {
		return receiver{}
	}
	if lits := c.objLits[id.Obj]; len(lits) > 0 {
		if len(lits) == 1 && c.objBinds[id.Obj] == 1 {
			return receiver{kind: "literal", lit: lits[0], obj: id.Obj}
		}
		return receiver{kind: "declared-type", obj: id.Obj}
	}
	var typ ast.Expr
	switch d := id.Obj.Decl.(type) {
	case *ast.Field:
		typ = d.Type
	case *ast.ValueSpec:
		typ = d.Type
	}
	if st, ok := typ.(*ast.StarExpr); ok {
		typ = st.X
	}
	if typ != nil && c.isTLSType(typ, "Config") {
		return receiver{kind: "declared-type", obj: id.Obj}
	}
	return receiver{}
}

func (c *fileCtx) visitAssign(as *ast.AssignStmt) {
	if c.hasPath[sshPath] && len(as.Lhs) == len(as.Rhs) {
		for i, lhs := range as.Lhs {
			sel, ok := lhs.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			// cfg.KeyExchanges = ..., or cfg.Config.KeyExchanges = ... on a ClientConfig.
			base := unparen(sel.X)
			if inner, ok := base.(*ast.SelectorExpr); ok && inner.Sel.Name == "Config" {
				base = unparen(inner.X)
			}
			if id, ok := base.(*ast.Ident); ok && id.Obj != nil && c.sshVar[id.Obj] {
				c.emitSSHField(as, sel.Sel.Name, as.Rhs[i], "AST_ASSIGNMENT")
			}
		}
	}
	if !c.hasPath["crypto/tls"] || len(as.Lhs) != len(as.Rhs) {
		return
	}
	for i, lhs := range as.Lhs {
		sel, ok := lhs.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "CurvePreferences" {
			continue
		}
		conf := "MEDIUM"
		if lit, ok := as.Rhs[i].(*ast.CompositeLit); ok {
			if arr, ok := lit.Type.(*ast.ArrayType); ok && c.isTLSType(arr.Elt, "CurveID") {
				conf = "HIGH"
			}
		}
		attrs := map[string]any{}
		var assumptions []string
		recv := c.resolveReceiver(sel.X)
		switch recv.kind {
		case "literal":
			conf = "HIGH"
			attrs["receiver"] = "literal"
			attrs["receiver_literal_line"] = c.fset.Position(recv.lit.Pos()).Line
			attrs["literal_fields"] = literalFields(recv.lit)
			attrs["max_version_resolved"] = !c.versionAttrs(recv.lit, recv.obj, attrs)
		case "declared-type":
			conf = "HIGH"
			attrs["receiver"] = "declared-type"
			// The value's initial MaxVersion is not visible here.
			c.versionAttrs(nil, recv.obj, attrs)
			attrs["max_version_resolved"] = false
			assumptions = append(assumptions, "The receiving crypto/tls.Config is declared elsewhere; its other fields (including MaxVersion) are not resolved.")
		default:
			attrs["receiver"] = "unresolved"
			attrs["max_version_resolved"] = false
			if conf != "HIGH" {
				assumptions = append(assumptions, "Receiver type is not resolved; assumed to be a crypto/tls.Config because the field is named CurvePreferences and the file imports crypto/tls.")
			}
		}
		c.bindingAttrs(as, nil, attrs)
		if f := c.classifyGroups(as, as.Rhs[i], "AST_ASSIGNMENT", conf, attrs); f != nil {
			f.Assumptions = append(f.Assumptions, assumptions...)
		}
	}
}

// classifyGroups emits a TLS_CONFIGURATION finding for an explicit
// CurvePreferences value and returns a pointer to it.
// A local group list followed through its bindings: a literal or an empty declaration,
// then appends of CurveID constants to itself. Anything else makes it unresolvable.
type curveOpKind int

const (
	curveStart  curveOpKind = iota // var g []tls.CurveID, or g := []tls.CurveID{...}
	curveAppend                    // g = append(g, tls.X25519, ...)
	curveOther                     // any other assignment to g
)

type curveOp struct {
	pos   token.Pos
	kind  curveOpKind
	elems []ast.Expr
}

func (c *fileCtx) isCurveSlice(t ast.Expr) bool {
	arr, ok := unparen(t).(*ast.ArrayType)
	return ok && arr.Len == nil && c.isTLSType(arr.Elt, "CurveID")
}

func (c *fileCtx) recordCurveOp(obj *ast.Object, v ast.Expr, pos token.Pos) {
	if lit, ok := c.curveListLit(v); ok {
		c.curveOps[obj] = append(c.curveOps[obj], curveOp{pos: pos, kind: curveStart, elems: lit.Elts})
		return
	}
	if call, ok := unparen(v).(*ast.CallExpr); ok && !call.Ellipsis.IsValid() && len(call.Args) >= 1 {
		if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "append" && fn.Obj == nil {
			if self, ok := unparen(call.Args[0]).(*ast.Ident); ok && self.Obj == obj {
				c.curveOps[obj] = append(c.curveOps[obj], curveOp{pos: pos, kind: curveAppend, elems: call.Args[1:]})
				return
			}
		}
	}
	if len(c.curveOps[obj]) > 0 { // only a variable already known as a group list is spoiled
		c.curveOps[obj] = append(c.curveOps[obj], curveOp{pos: pos, kind: curveOther})
	}
}

// builtCurveList returns the list a local variable holds where it is used, when every
// binding before that point is the start of the list (a literal, or an empty declaration)
// or an append of plain elements to it.
func (c *fileCtx) builtCurveList(obj *ast.Object, use token.Pos) (*ast.CompositeLit, bool) {
	ops := c.curveOps[obj]
	if len(ops) == 0 || ops[0].kind != curveStart {
		return nil, false
	}
	var elems []ast.Expr
	for i, op := range ops {
		if op.pos >= use {
			break
		}
		switch {
		case op.kind == curveStart && i == 0:
			elems = append(elems, op.elems...)
		case op.kind == curveAppend:
			elems = append(elems, op.elems...)
		default:
			return nil, false
		}
	}
	// An empty result (var g []tls.CurveID, never appended to) is a nil list: Go's defaults.
	return &ast.CompositeLit{Lbrace: ops[0].pos, Elts: elems}, true
}

func (c *fileCtx) classifyGroups(node ast.Node, value ast.Expr, evType, conf string, attrs map[string]any) *Finding {
	if isNilIdent(value) {
		return c.emitTLS(node, "go-tls-default-groups", "TLS key exchange (Go default groups)", conf, evType, attrs,
			[]string{"CurvePreferences is explicitly nil, which selects the Go default group list."})
	}
	if id, ok := value.(*ast.Ident); ok && id.Obj != nil {
		if declared, ok := c.curveVars[id.Obj]; ok && c.objBinds[id.Obj] <= 1 {
			attrs["curve_preferences_variable"] = id.Name
			attrs["curve_preferences_declared_line"] = c.fset.Position(declared.Pos()).Line
			value = declared
		} else if built, ok := c.builtCurveList(id.Obj, node.Pos()); ok {
			attrs["curve_preferences_variable"] = id.Name
			attrs["curve_preferences_bindings"] = len(c.curveOps[id.Obj])
			value = built
		}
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

// ---- where a configuration lives (used to generate regression tests) ----

// bindingAttrs records the top-level function that contains n or, for a
// literal that directly initialises a package-level variable, that variable.
func (c *fileCtx) bindingAttrs(n ast.Node, lit *ast.CompositeLit, attrs map[string]any) {
	if c.file.Name != nil {
		attrs["package_name"] = c.file.Name.Name
	}
	for _, d := range c.file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Pos() <= n.Pos() && n.Pos() < fd.End() {
			attrs["enclosing_function"] = c.funcInfo(fd)
			return
		}
	}
	if lit != nil {
		if pv, ok := c.pkgVars[lit]; ok {
			attrs["package_var"] = map[string]any{"name": pv.name, "pointer": pv.pointer}
		}
	}
}

func (c *fileCtx) funcInfo(fd *ast.FuncDecl) map[string]any {
	params, variadic := []map[string]any{}, false
	if fd.Type.Params != nil {
		for _, field := range fd.Type.Params.List {
			if _, ok := field.Type.(*ast.Ellipsis); ok {
				variadic = true
			}
			names := []string{""}
			if len(field.Names) > 0 {
				names = names[:0]
				for _, n := range field.Names {
					names = append(names, n.Name)
				}
			}
			for _, name := range names {
				params = append(params, map[string]any{"name": name, "type": c.exprText(field.Type), "canonical": c.typeCanon(field.Type)})
			}
		}
	}
	results := []map[string]any{}
	if fd.Type.Results != nil {
		for _, field := range fd.Type.Results.List {
			n := len(field.Names)
			if n == 0 {
				n = 1
			}
			for i := 0; i < n; i++ {
				results = append(results, map[string]any{"type": c.exprText(field.Type), "canonical": c.typeCanon(field.Type)})
			}
		}
	}
	return map[string]any{
		"name":            fd.Name.Name,
		"is_method":       fd.Recv != nil,
		"has_type_params": fd.Type.TypeParams != nil && len(fd.Type.TypeParams.List) > 0,
		"variadic":        variadic,
		"params":          params,
		"results":         results,
	}
}

// typeCanon renders a type expression with import aliases replaced by import
// paths, e.g. "*crypto/tls.Config". Unsupported shapes start with "?".
func (c *fileCtx) typeCanon(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return "*" + c.typeCanon(x.X)
	case *ast.ParenExpr:
		return c.typeCanon(x.X)
	case *ast.SelectorExpr:
		if pkg, ok := c.pkgOf(x.X); ok {
			return pkg + "." + x.Sel.Name
		}
	case *ast.ArrayType:
		if x.Len == nil {
			return "[]" + c.typeCanon(x.Elt)
		}
	case *ast.Ellipsis:
		return "..." + c.typeCanon(x.Elt)
	}
	return "?" + c.exprText(e)
}

// ---- helpers -----------------------------------------------------------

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

func joinInts(v []int) string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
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

// ---- group lists returned from a helper function ----

// visitCurveHelper reports a []tls.CurveID literal returned by a function whose
// only result is []tls.CurveID. The list is not tied to a tls.Config here, so
// the finding is MEDIUM confidence and no recipe edits it.
func (c *fileCtx) visitCurveHelper(fd *ast.FuncDecl) {
	if fd.Body == nil || fd.Type.Results == nil || len(fd.Type.Results.List) != 1 {
		return
	}
	res := fd.Type.Results.List[0]
	arr, ok := res.Type.(*ast.ArrayType)
	if !ok || arr.Len != nil || len(res.Names) > 1 || !c.isTLSType(arr.Elt, "CurveID") {
		return
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			if len(x.Results) != 1 {
				return true
			}
			if lit, ok := c.curveListLit(x.Results[0]); ok {
				c.classifyGroups(lit, lit, "AST_RETURN_VALUE", "MEDIUM", map[string]any{"returned_from_function": fd.Name.Name})
			}
		}
		return true
	})
}

// ---- TLS 1.2 cipher suites ----

// tls12Suite splits the name of a TLS 1.0-1.2 cipher suite constant into its
// key exchange and authentication algorithms. TLS 1.3 suites (TLS_AES_...,
// TLS_CHACHA20_...) name neither and are not matched.
func tls12Suite(name string) (kex, auth string, ok bool) {
	switch {
	case strings.HasPrefix(name, "TLS_ECDHE_RSA_WITH_"):
		return "ECDHE", "RSA", true
	case strings.HasPrefix(name, "TLS_ECDHE_ECDSA_WITH_"):
		return "ECDHE", "ECDSA", true
	case strings.HasPrefix(name, "TLS_RSA_WITH_"):
		return "RSA key transport", "RSA", true
	}
	return "", "", false
}

// minSuiteTable is how many cipher suites a map needs to count as a lookup table.
const minSuiteTable = 3

// visitSuiteTable reports a map literal that maps names to TLS 1.2 cipher suites, or suites to
// names, once, as a table of what can be configured. Its entries are not reported one by one: a
// lookup table is not a configured preference. A slice of suites is a preference list and keeps a
// finding per entry.
func (c *fileCtx) visitSuiteTable(lit *ast.CompositeLit) bool {
	if _, ok := lit.Type.(*ast.MapType); !ok {
		return false
	}
	var suites []*ast.SelectorExpr
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		for _, e := range []ast.Expr{kv.Key, kv.Value} {
			if sel, ok := e.(*ast.SelectorExpr); ok {
				if pkg, ok := c.pkgOf(sel.X); ok && pkg == "crypto/tls" {
					if _, _, ok := tls12Suite(sel.Sel.Name); ok {
						suites = append(suites, sel)
					}
				}
			}
		}
	}
	if len(suites) < minSuiteTable {
		return false
	}
	names := make([]string, 0, len(suites))
	for _, sel := range suites {
		c.handled[sel] = true
		names = append(names, sel.Sel.Name)
	}
	start, end := c.fset.Position(lit.Pos()), c.fset.Position(lit.Lbrace)
	c.hitPath["crypto/tls"] = true
	c.out = append(c.out, Finding{
		RuleID: "go-tls-cipher-suite-table", FilePath: c.rel,
		StartLine: start.Line, EndLine: end.Line, StartColumn: start.Column,
		Algorithm: fmt.Sprintf("TLS 1.2 cipher suite table (%d suites)", len(suites)),
		Purpose:   PurposeTLSConfiguration, Library: "crypto/tls",
		Symbol: "crypto/tls cipher suites", Operation: "cipher-suite-lookup-table",
		DetectionKind: KindAPIReference, EvidenceType: "AST_COMPOSITE_LITERAL",
		Snippet: c.snippet(start.Line, end.Line), Confidence: "MEDIUM",
		Attributes: map[string]any{"cipher_suites": names, "entries": len(lit.Elts)},
		Assumptions: []string{
			"A map from names to cipher suites, or back, lists what can be configured; which suites are enabled is decided where the map is used.",
		},
	})
	return true
}

func (c *fileCtx) emitCipherSuite(sel *ast.SelectorExpr, kex, auth string) {
	start, end := c.fset.Position(sel.Pos()), c.fset.Position(sel.End())
	c.hitPath["crypto/tls"] = true
	c.out = append(c.out, Finding{
		RuleID: "go-tls-cipher-suite", FilePath: c.rel,
		StartLine: start.Line, EndLine: end.Line, StartColumn: start.Column,
		Algorithm: "TLS 1.2 cipher suite " + sel.Sel.Name, Purpose: PurposeTLSConfiguration, Library: "crypto/tls",
		Symbol: "crypto/tls." + sel.Sel.Name, Operation: "cipher-suite-selection",
		DetectionKind: KindAPIReference, EvidenceType: "AST_SELECTOR",
		Snippet: c.snippet(start.Line, end.Line), Confidence: "MEDIUM",
		Attributes: map[string]any{"cipher_suite": sel.Sel.Name, "key_exchange": kex, "authentication": auth},
		Assumptions: []string{
			"The constant is referenced here; whether it ends up in a CipherSuites list that is used is not determined.",
			"These suites apply only when TLS 1.2 or older is negotiated; TLS 1.3 ignores CipherSuites.",
		},
	})
}

// ---- golang.org/x/crypto/ssh ----

const sshPath = "golang.org/x/crypto/ssh"

// visitMethodValue reports k.Sign taken as a value (not called) on a key whose
// type is known. A call k.Sign(...) is handled by visitCall, which runs first.
func (c *fileCtx) visitMethodValue(sel *ast.SelectorExpr) {
	if c.handled[sel] {
		return
	}
	t, ok := c.exprType(sel.X)
	if !ok {
		return
	}
	r, ok := methodOps[t][sel.Sel.Name]
	if !ok {
		return
	}
	c.handled[sel] = true
	c.emitSymbol(sel, t.Path, t.Name+"."+sel.Sel.Name, r, KindConfirmedCall, "AST_METHOD_VALUE", "HIGH",
		[]string{fmt.Sprintf("The method is taken as a value on a %s.%s; it runs wherever that value is called.", t.Path, t.Name)})
}

func (c *fileCtx) isSSHConfigType(e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	return c.isSSHConfig(unparen(e))
}

func (c *fileCtx) isSSHConfig(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := c.pkgOf(sel.X)
	return ok && pkg == sshPath && (sel.Sel.Name == "Config" || sel.Sel.Name == "ClientConfig" || sel.Sel.Name == "ServerConfig")
}

// visitSSHConfig reports an explicit KeyExchanges list in an ssh.Config,
// ssh.ClientConfig or ssh.ServerConfig literal. A configuration without the
// field uses the library's defaults, which depend on the library version and
// are not reported.
func (c *fileCtx) visitSSHConfig(lit *ast.CompositeLit) {
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); ok {
			c.emitSSHField(kv, key.Name, kv.Value, "AST_COMPOSITE_LITERAL")
		}
	}
}

// sshStrings reads a []string{"a", "b"} literal.
func sshStrings(e ast.Expr) ([]string, bool) {
	list, ok := unparen(e).(*ast.CompositeLit)
	if !ok || len(list.Elts) == 0 {
		return nil, false
	}
	var names []string
	for _, el := range list.Elts {
		bl, ok := el.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return nil, false
		}
		v, err := strconv.Unquote(bl.Value)
		if err != nil {
			return nil, false
		}
		names = append(names, v)
	}
	return names, true
}

// emitSSHField reports KeyExchanges and HostKeyAlgorithms, whether set in a
// literal or assigned to a variable known to hold an SSH configuration.
func (c *fileCtx) emitSSHField(at ast.Node, field string, value ast.Expr, evidence string) {
	switch field {
	case "KeyExchanges":
		c.emitSSHKex(at, value, evidence)
	case "HostKeyAlgorithms":
		attrs := map[string]any{}
		conf, alg := "HIGH", "SSH host key algorithms (not statically resolved)"
		if names, ok := sshStrings(value); ok {
			attrs["host_key_algorithms"] = names
			alg = "SSH host key algorithms: " + strings.Join(names, ", ")
		} else {
			attrs["host_key_algorithms_unresolved"] = true
			conf = "LOW"
		}
		start, end := c.fset.Position(at.Pos()), c.fset.Position(at.End())
		c.hitPath[sshPath] = true
		c.out = append(c.out, Finding{
			RuleID: "go-ssh-hostkey-algorithms", FilePath: c.rel,
			StartLine: start.Line, EndLine: end.Line, StartColumn: start.Column,
			Algorithm: alg, Purpose: PurposeDigitalSignature, Library: sshPath,
			Symbol: sshPath + ".ClientConfig.HostKeyAlgorithms", Operation: "host-key-algorithm-selection",
			DetectionKind: KindConfiguration, EvidenceType: evidence,
			Snippet: c.snippet(start.Line, end.Line), Confidence: conf, Attributes: attrs,
			Assumptions: []string{"These are the signature algorithms accepted for the server's host key."},
		})
	}
}

func (c *fileCtx) emitSSHKex(at ast.Node, value ast.Expr, evidence string) {
	{
		attrs := map[string]any{}
		conf := "HIGH"
		alg := "SSH key exchange (algorithms not statically resolved)"
		names, resolved := sshStrings(value)
		if resolved {
			pq := false
			classical := false
			for _, n := range names {
				if strings.Contains(n, "mlkem") || strings.Contains(n, "sntrup") {
					pq = true
				} else {
					classical = true
				}
			}
			attrs["key_exchanges"] = names
			attrs["hybrid_listed"] = pq
			attrs["classical_listed"] = classical
			alg = "SSH key exchange: " + strings.Join(names, ", ")
		} else {
			attrs["key_exchanges_unresolved"] = true
			attrs["key_exchanges_expr"] = c.exprText(value)
			conf = "LOW"
		}
		start, end := c.fset.Position(at.Pos()), c.fset.Position(at.End())
		c.hitPath[sshPath] = true
		c.out = append(c.out, Finding{
			RuleID: "go-ssh-kex", FilePath: c.rel,
			StartLine: start.Line, EndLine: end.Line, StartColumn: start.Column,
			Algorithm: alg, Purpose: PurposeKeyEstablishment, Library: sshPath,
			Symbol: sshPath + ".Config.KeyExchanges", Operation: "key-exchange-selection",
			DetectionKind: KindConfiguration, EvidenceType: evidence,
			Snippet: c.snippet(start.Line, end.Line), Confidence: conf,
			Attributes:  attrs,
			Assumptions: []string{"The algorithm actually negotiated also depends on what the remote peer offers."},
		})
	}
}
