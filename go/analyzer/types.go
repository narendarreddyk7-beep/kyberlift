package main

// Syntactic type tracking for cryptographic key values.
//
// Operations are often reached through a method rather than a package function:
// key.Sign(...) instead of rsa.SignPKCS1v15(...). Resolving the receiver needs
// the type of `key`. A full type checker (go/types) would need every dependency
// of the scanned module to be present, which would make findings depend on
// whether `go mod download` had been run; the scanner must stay parse-only and
// deterministic. So this file tracks types syntactically, from the places a type
// is written down: declarations, parameters, receivers, struct fields (including
// embedded structs), type aliases, the declared results of functions, the
// element type of a slice, array or map, and the documented result of a
// constructor. Facts about structs, aliases and function results are shared by
// all files of one package in one directory (pkgFacts).
//
// It is deliberately incomplete. A symbol whose type cannot be read off the
// source is simply not tracked, and no finding is produced for it.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// pkgFacts are type facts written down at package level, gathered from every
// file of one package before any of them is analysed.
type pkgFacts struct {
	fieldType   map[string]map[string]cryptoType // struct -> field -> key type
	embedded    map[string][]string              // struct -> embedded struct names of this package
	alias       map[string]cryptoType            // type A = *rsa.PrivateKey
	funcResult  map[string][]cryptoType          // "f" or "T.m" -> results (zero value: not a key type)
	fieldStruct map[string]map[string]string     // struct -> field -> struct of this package it holds
	fieldParam  map[string]map[string]int        // generic struct -> field -> index of the type parameter it has
	// Other packages of the same module, by import path. Shared by every package of one scan.
	others map[string]*pkgFacts
}

func newPkgFacts() *pkgFacts {
	return &pkgFacts{
		fieldType: map[string]map[string]cryptoType{}, embedded: map[string][]string{},
		alias: map[string]cryptoType{}, funcResult: map[string][]cryptoType{},
		fieldStruct: map[string]map[string]string{}, others: map[string]*pkgFacts{},
		fieldParam: map[string]map[string]int{},
	}
}

// importsOf reads the import table of a parsed file.
func importsOf(f *ast.File) (imports map[string]string, hasPath map[string]bool, dotPaths []string) {
	imports, hasPath = map[string]string{}, map[string]bool{}
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil || p == "" {
			continue
		}
		hasPath[p] = true
		name := defaultImportName(p)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "." {
			dotPaths = append(dotPaths, p)
		}
		if name != "_" && name != "." {
			imports[name] = p
		}
	}
	return imports, hasPath, dotPaths
}

// packageKey parses just far enough to name the package of a source file.
func packageName(src []byte) string {
	f, _ := parser.ParseFile(token.NewFileSet(), "", src, parser.PackageClauseOnly)
	if f == nil || f.Name == nil {
		return ""
	}
	return f.Name.Name
}

// addFile records the package-level facts of one file. Each file is read with
// its own imports, so `rsa` in one file and `r` in another both resolve.
func (p *pkgFacts) addFile(src []byte) {
	defer func() { _ = recover() }() // facts are best effort; a file that cannot be read adds none
	f, _ := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
	if f == nil {
		return
	}
	imports, _, _ := importsOf(f)
	c := &fileCtx{imports: imports, facts: p}
	// Aliases first: fields and results may be written in terms of them.
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, sp := range gd.Specs {
			if ts, ok := sp.(*ast.TypeSpec); ok && ts.Assign.IsValid() {
				if t, ok := c.typeExpr(ts.Type); ok {
					p.alias[ts.Name.Name] = t
				}
			}
		}
	}
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.GenDecl:
			for _, sp := range x.Specs {
				ts, ok := sp.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if it, ok := ts.Type.(*ast.InterfaceType); ok {
					p.addInterface(c, ts.Name.Name, it)
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				params := typeParamIndex(ts.TypeParams)
				for _, fld := range st.Fields.List {
					if idx, ok := params[typeParamName(fld.Type)]; ok && len(fld.Names) > 0 {
						if p.fieldParam[ts.Name.Name] == nil {
							p.fieldParam[ts.Name.Name] = map[string]int{}
						}
						for _, name := range fld.Names {
							p.fieldParam[ts.Name.Name][name.Name] = idx
						}
						continue
					}
					if len(fld.Names) == 0 {
						if name := structName(fld.Type); name != "" {
							p.embedded[ts.Name.Name] = append(p.embedded[ts.Name.Name], name)
						}
						continue
					}
					t, ok := c.typeExpr(fld.Type)
					if !ok {
						if inner := structName(fld.Type); inner != "" {
							for _, name := range fld.Names {
								if p.fieldStruct[ts.Name.Name] == nil {
									p.fieldStruct[ts.Name.Name] = map[string]string{}
								}
								p.fieldStruct[ts.Name.Name][name.Name] = inner
							}
						}
						continue
					}
					for _, name := range fld.Names {
						if p.fieldType[ts.Name.Name] == nil {
							p.fieldType[ts.Name.Name] = map[string]cryptoType{}
						}
						p.fieldType[ts.Name.Name][name.Name] = t
					}
				}
			}
		case *ast.FuncDecl:
			if x.Type.Results == nil {
				continue
			}
			results, tracked := resultTypes(c, x.Type.Results)
			if !tracked {
				continue
			}
			key := x.Name.Name
			if x.Recv != nil && len(x.Recv.List) == 1 {
				recv := structName(x.Recv.List[0].Type)
				if recv == "" {
					continue
				}
				key = recv + "." + key
			}
			p.funcResult[key] = results
		}
	}
}

// addInterface records the declared results of an interface's methods, so that
// k.Signing() on a value of interface type Keys is typed like a method of a struct.
func (p *pkgFacts) addInterface(c *fileCtx, name string, it *ast.InterfaceType) {
	if it.Methods == nil {
		return
	}
	for _, m := range it.Methods.List {
		ft, ok := m.Type.(*ast.FuncType)
		if !ok || len(m.Names) != 1 || ft.Results == nil {
			continue
		}
		if results, ok := resultTypes(c, ft.Results); ok {
			p.funcResult[name+"."+m.Names[0].Name] = results
		}
	}
}

// resultTypes reads a function's declared results; ok is false when none is a key type.
func resultTypes(c *fileCtx, list *ast.FieldList) ([]cryptoType, bool) {
	var results []cryptoType
	tracked := false
	for _, fld := range list.List {
		t, ok := c.typeExpr(fld.Type)
		tracked = tracked || ok
		n := len(fld.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			results = append(results, t)
		}
	}
	return results, tracked
}

// typeParamIndex maps the type parameter names of a generic declaration to their position.
func typeParamIndex(list *ast.FieldList) map[string]int {
	out := map[string]int{}
	if list == nil {
		return out
	}
	i := 0
	for _, fld := range list.List {
		for _, n := range fld.Names {
			out[n.Name] = i
			i++
		}
	}
	return out
}

// typeParamName names the type parameter a field is declared with (T or *T), or "".
func typeParamName(e ast.Expr) string {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// typeArgs splits a generic instantiation Holder[A] or Holder[A, B] into its base and arguments.
func typeArgs(e ast.Expr) (ast.Expr, []ast.Expr) {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	switch x := e.(type) {
	case *ast.IndexExpr:
		return x.X, []ast.Expr{x.Index}
	case *ast.IndexListExpr:
		return x.X, x.Indices
	}
	return nil, nil
}

// field finds a key-typed field of a struct, following embedded structs the
// way Go promotes fields: the shallowest depth wins, and two candidates at the
// same depth are ambiguous and resolve to nothing.
func (p *pkgFacts) field(structType, name string) (cryptoType, bool) {
	if path, st, foreign := strings.Cut(structType, "\x00"); foreign {
		// A struct of another package of the module: only its exported fields are reachable.
		other := p.others[path]
		if other == nil || !ast.IsExported(name) {
			return cryptoType{}, false
		}
		return other.field(st, name)
	}
	level := []string{structType}
	seen := map[string]bool{structType: true}
	for depth := 0; depth < 4 && len(level) > 0; depth++ {
		var found []cryptoType
		var next []string
		for _, st := range level {
			if t, ok := p.fieldType[st][name]; ok {
				found = append(found, t)
			}
			for _, e := range p.embedded[st] {
				if !seen[e] {
					seen[e] = true
					next = append(next, e)
				}
			}
		}
		if len(found) == 1 {
			return found[0], true
		}
		if len(found) > 1 {
			return cryptoType{}, false
		}
		level = next
	}
	return cryptoType{}, false
}

// cryptoType is a key type from a cryptographic package, as written in source.
type cryptoType struct {
	Path string // import path, e.g. "crypto/rsa"
	Name string // type name, e.g. "PrivateKey"
}

// methodOps lists the methods of each tracked key type that perform a
// cryptographic operation. Only methods confirmed against the standard library
// documentation are listed.
var methodOps = map[cryptoType]map[string]rule{
	{"crypto/rsa", "PrivateKey"}: {
		"Sign":    {"go-rsa-sign", "RSA", PurposeDigitalSignature, "sign"},
		"Decrypt": {"go-rsa-encrypt", "RSA", PurposePublicKeyEncryption, "decrypt"},
	},
	{"crypto/ecdsa", "PrivateKey"}: {
		"Sign": {"go-ecdsa-sign", "ECDSA", PurposeDigitalSignature, "sign"},
		"ECDH": {"go-ecdh-agree", "ECDH", PurposeKeyEstablishment, "key-agreement"},
	},
	{"crypto/ed25519", "PrivateKey"}: {
		"Sign": {"go-ed25519-sign", "Ed25519", PurposeDigitalSignature, "sign"},
	},
	{"crypto/ecdh", "PrivateKey"}: {
		"ECDH": {"go-ecdh-agree", "ECDH", PurposeKeyEstablishment, "key-agreement"},
	},
	{"crypto/mlkem", "DecapsulationKey768"}: {
		"Decapsulate": {"go-mlkem-method", "ML-KEM-768", PurposeKeyEncapsulation, "decapsulate"},
	},
	{"crypto/mlkem", "DecapsulationKey1024"}: {
		"Decapsulate": {"go-mlkem-method", "ML-KEM-1024", PurposeKeyEncapsulation, "decapsulate"},
	},
	{"crypto/mlkem", "EncapsulationKey768"}: {
		"Encapsulate": {"go-mlkem-method", "ML-KEM-768", PurposeKeyEncapsulation, "encapsulate"},
	},
	{"crypto/mlkem", "EncapsulationKey1024"}: {
		"Encapsulate": {"go-mlkem-method", "ML-KEM-1024", PurposeKeyEncapsulation, "encapsulate"},
	},
}

// constructorResults gives the result types of functions that return a tracked
// key type, in result order, so that `key, err := rsa.GenerateKey(...)` types key.
var constructorResults = map[string]map[string][]cryptoType{
	"crypto/rsa": {
		"GenerateKey":           {{"crypto/rsa", "PrivateKey"}},
		"GenerateMultiPrimeKey": {{"crypto/rsa", "PrivateKey"}},
	},
	"crypto/ecdsa": {
		"GenerateKey": {{"crypto/ecdsa", "PrivateKey"}},
	},
	"crypto/ed25519": {
		"GenerateKey":    {{"crypto/ed25519", "PublicKey"}, {"crypto/ed25519", "PrivateKey"}},
		"NewKeyFromSeed": {{"crypto/ed25519", "PrivateKey"}},
	},
	// x509 parse functions with a single documented key type. ParsePKCS8PrivateKey and
	// ParsePKIXPublicKey return any and are not listed.
	"crypto/x509": {
		"ParsePKCS1PrivateKey": {{"crypto/rsa", "PrivateKey"}},
		"ParseECPrivateKey":    {{"crypto/ecdsa", "PrivateKey"}},
	},
	"crypto/mlkem": {
		"GenerateKey768":          {{"crypto/mlkem", "DecapsulationKey768"}},
		"GenerateKey1024":         {{"crypto/mlkem", "DecapsulationKey1024"}},
		"NewDecapsulationKey768":  {{"crypto/mlkem", "DecapsulationKey768"}},
		"NewDecapsulationKey1024": {{"crypto/mlkem", "DecapsulationKey1024"}},
		"NewEncapsulationKey768":  {{"crypto/mlkem", "EncapsulationKey768"}},
		"NewEncapsulationKey1024": {{"crypto/mlkem", "EncapsulationKey1024"}},
	},
}

// typeExpr reads a crypto key type off a type expression: rsa.PrivateKey,
// *rsa.PrivateKey, or an alias of either declared in this package.
func (c *fileCtx) typeExpr(e ast.Expr) (cryptoType, bool) {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.Ident:
			// Only a package-level type name: a local declaration of the same name shadows it.
			if x.Obj != nil && x.Obj.Kind != ast.Typ {
				return cryptoType{}, false
			}
			if x.Obj != nil {
				if ts, ok := x.Obj.Decl.(*ast.TypeSpec); !ok || !ts.Assign.IsValid() {
					return cryptoType{}, false
				}
			}
			t, ok := c.facts.alias[x.Name]
			return t, ok
		default:
			sel, ok := e.(*ast.SelectorExpr)
			if !ok {
				return cryptoType{}, false
			}
			pkg, ok := c.pkgOf(sel.X)
			if !ok {
				return cryptoType{}, false
			}
			t := cryptoType{pkg, sel.Sel.Name}
			if _, tracked := methodOps[t]; !tracked {
				return cryptoType{}, false
			}
			return t, true
		}
	}
}

// fieldStructOf names the struct held by a field, following embedded structs
// the same way field does. Foreign structs are followed one package deep.
func (p *pkgFacts) fieldStructOf(structType, name string) string {
	if path, st, foreign := strings.Cut(structType, "\x00"); foreign {
		other := p.others[path]
		if other == nil || !ast.IsExported(name) {
			return ""
		}
		inner := other.fieldStructOf(st, name)
		if inner == "" || strings.Contains(inner, "\x00") {
			return ""
		}
		return path + "\x00" + inner
	}
	level := []string{structType}
	seen := map[string]bool{structType: true}
	for depth := 0; depth < 4 && len(level) > 0; depth++ {
		var found []string
		var next []string
		for _, st := range level {
			if inner, ok := p.fieldStruct[st][name]; ok {
				found = append(found, inner)
			}
			for _, e := range p.embedded[st] {
				if !seen[e] {
					seen[e] = true
					next = append(next, e)
				}
			}
		}
		if len(found) == 1 {
			return found[0]
		}
		if len(found) > 1 {
			return ""
		}
		level = next
	}
	return ""
}

// structRef names a struct type written in this file: "T" for one of this
// package, "import/path\x00T" for one of another package of the module.
func (c *fileCtx) structRef(e ast.Expr) string {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	if base, _ := typeArgs(e); base != nil {
		e = base // Holder[*ecdsa.PrivateKey] is a Holder
	}
	if name := structName(e); name != "" {
		return name
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkg, ok := c.pkgOf(sel.X)
	if !ok || c.facts.others[pkg] == nil {
		return ""
	}
	return pkg + "\x00" + sel.Sel.Name
}

// structOf names the struct type of an expression: a variable of a struct type,
// or a struct-typed field of one (s.keys).
func (c *fileCtx) structOf(e ast.Expr) string {
	switch x := unparen(e).(type) {
	case *ast.Ident:
		if x.Obj == nil {
			return ""
		}
		return c.recvType[x.Obj]
	case *ast.SelectorExpr:
		base := c.structOf(x.X)
		if base == "" {
			return ""
		}
		return c.facts.fieldStructOf(base, x.Sel.Name)
	case *ast.IndexExpr: // entries[i] or byID[id] of a slice or map of structs
		if id, ok := unparen(x.X).(*ast.Ident); ok && id.Obj != nil {
			return c.elemStruct[id.Obj]
		}
	case *ast.StarExpr:
		return c.structOf(x.X)
	}
	return ""
}

// elemStructExpr names the struct held by a slice, array, map or channel type, or "".
func (c *fileCtx) elemStructExpr(e ast.Expr) string {
	switch x := unparen(e).(type) {
	case *ast.ArrayType:
		return c.structRef(x.Elt)
	case *ast.MapType:
		return c.structRef(x.Value)
	case *ast.Ellipsis:
		return c.structRef(x.Elt)
	case *ast.ChanType:
		return c.structRef(x.Value)
	}
	return ""
}

// elemTypeExpr reads the key type held by a slice, array, map or channel type.
func (c *fileCtx) elemTypeExpr(e ast.Expr) (cryptoType, bool) {
	switch x := unparen(e).(type) {
	case *ast.ArrayType:
		return c.typeExpr(x.Elt)
	case *ast.MapType:
		return c.typeExpr(x.Value)
	case *ast.Ellipsis:
		return c.typeExpr(x.Elt)
	case *ast.ChanType:
		return c.typeExpr(x.Value)
	}
	return cryptoType{}, false
}

// declare records what a written-down type says about the named symbols.
func (c *fileCtx) declare(names []*ast.Ident, typ ast.Expr) {
	if typ == nil {
		return
	}
	t, isKey := c.typeExpr(typ)
	elem, isContainer := c.elemTypeExpr(typ)
	_, isChan := unparen(typ).(*ast.ChanType)
	st := c.structRef(typ)
	ssh := c.isSSHConfigType(typ)
	elemSt := c.elemStructExpr(typ)
	_, args := typeArgs(typ)
	for _, n := range names {
		if n.Obj == nil {
			continue
		}
		if elemSt != "" {
			c.elemStruct[n.Obj] = elemSt
		}
		if len(args) > 0 {
			c.symArgs[n.Obj] = args
		}
		switch {
		case isKey:
			c.symType[n.Obj] = t
		case isContainer:
			c.symElem[n.Obj] = elem
			if isChan {
				c.symChan[n.Obj] = true
			}
		case ssh:
			c.sshVar[n.Obj] = true
		case st != "":
			c.recvType[n.Obj] = st
		}
	}
}

// indexTypes fills symType, symElem and recvType. Called once per file, after
// the package facts are complete.
func (c *fileCtx) indexTypes() {
	// Receivers, parameters and named results carry written-down types.
	for _, d := range c.file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		for _, list := range []*ast.FieldList{fd.Recv, fd.Type.Params, fd.Type.Results} {
			if list == nil {
				continue
			}
			for _, fld := range list.List {
				c.declare(fld.Names, fld.Type)
			}
		}
	}

	// Declarations and assignments inside and outside function bodies.
	ast.Inspect(c.file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			if x.Type.Params != nil {
				for _, fld := range x.Type.Params.List {
					c.declare(fld.Names, fld.Type)
				}
			}
		case *ast.ValueSpec:
			c.declare(x.Names, x.Type)
			for i, name := range x.Names {
				if name.Obj == nil {
					continue
				}
				// A declared key type stands. An interface type (var s crypto.Signer = key)
				// says nothing, so the value assigned decides.
				if _, typed := c.symType[name.Obj]; !typed {
					c.bind(name.Obj, x.Values, i, len(x.Names))
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Obj != nil {
					c.bind(id.Obj, x.Rhs, i, len(x.Lhs))
				}
			}
		case *ast.RangeStmt:
			// for _, k := range keys: the value variable takes the element type.
			v := x.Value
			if src, ok := unparen(x.X).(*ast.Ident); ok && src.Obj != nil && c.symChan[src.Obj] {
				v = x.Key // for k := range ch: the only variable is the element
			}
			if id, ok := v.(*ast.Ident); ok && id.Obj != nil {
				if t, ok := c.exprElem(x.X); ok {
					c.symType[id.Obj] = t
				} else if src, ok := unparen(x.X).(*ast.Ident); ok && src.Obj != nil && c.elemStruct[src.Obj] != "" {
					c.recvType[id.Obj] = c.elemStruct[src.Obj] // for _, s := range slots, slots []slot
				}
			}
		case *ast.TypeSwitchStmt:
			c.narrowTypeSwitch(x)
		}
		return true
	})
}

// narrowTypeSwitch types the switch variable inside each case that names exactly one
// key type: in `switch k := v.(type) { case *rsa.PrivateKey: k.Sign(...) }` k is an RSA
// key in that clause only. The parser gives every clause the same object, so each use
// is typed by itself rather than the variable.
func (c *fileCtx) narrowTypeSwitch(ts *ast.TypeSwitchStmt) {
	as, ok := ts.Assign.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 {
		return
	}
	v, ok := as.Lhs[0].(*ast.Ident)
	if !ok || v.Obj == nil {
		return
	}
	for _, st := range ts.Body.List {
		cc, ok := st.(*ast.CaseClause)
		if !ok || len(cc.List) != 1 {
			continue // default, or several types: the variable keeps the switched value's type
		}
		t, ok := c.typeExpr(cc.List[0])
		if !ok {
			continue
		}
		for _, s := range cc.Body {
			ast.Inspect(s, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Obj == v.Obj {
					c.identType[id] = t
				}
				return true
			})
		}
	}
}

// bind types an assignment target from the value assigned to it.
func (c *fileCtx) bind(obj *ast.Object, rhs []ast.Expr, i, n int) {
	if t, ok := c.valueType(rhs, i, n); ok {
		c.symType[obj] = t
		return
	}
	if len(rhs) != n {
		return
	}
	if t, ok := c.exprElem(rhs[i]); ok {
		c.symElem[obj] = t
		return
	}
	// v := T{...} or v := &T{...} for a struct of this package.
	e := unparen(rhs[i])
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = unparen(u.X)
	}
	if lit, ok := e.(*ast.CompositeLit); ok && lit.Type != nil {
		if c.isSSHConfigType(lit.Type) {
			c.sshVar[obj] = true
		} else if st := c.structRef(lit.Type); st != "" {
			c.recvType[obj] = st
			if _, args := typeArgs(lit.Type); len(args) > 0 {
				c.symArgs[obj] = args
			}
		} else if st := c.elemStructExpr(lit.Type); st != "" {
			c.elemStruct[obj] = st
		}
	}
	// load := func() *rsa.PrivateKey { ... }: a later load() returns what the literal declares.
	if fl, ok := e.(*ast.FuncLit); ok && fl.Type.Results != nil {
		if results, ok := resultTypes(c, fl.Type.Results); ok {
			c.funcVar[obj] = results
		}
	}
}

// exprElem resolves the key type held by a slice, array or map value.
func (c *fileCtx) exprElem(e ast.Expr) (cryptoType, bool) {
	switch x := unparen(e).(type) {
	case *ast.Ident:
		if x.Obj == nil {
			return cryptoType{}, false
		}
		t, ok := c.symElem[x.Obj]
		return t, ok
	case *ast.CompositeLit:
		if x.Type == nil {
			return cryptoType{}, false
		}
		return c.elemTypeExpr(x.Type)
	}
	return cryptoType{}, false
}

// valueType types the i-th of n assignment targets from the right-hand side,
// covering both `a, b := f()` and `a, b := x, y`.
func (c *fileCtx) valueType(rhs []ast.Expr, i, n int) (cryptoType, bool) {
	if len(rhs) == n {
		return c.exprType(rhs[i])
	}
	if len(rhs) != 1 {
		return cryptoType{}, false
	}
	// k, ok := keys[id]   k, ok := v.(*rsa.PrivateKey)   k, ok := <-ch
	if i == 0 && n == 2 {
		switch x := unparen(rhs[0]).(type) {
		case *ast.IndexExpr:
			return c.exprElem(x.X)
		case *ast.TypeAssertExpr:
			if x.Type != nil {
				return c.typeExpr(x.Type)
			}
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				return c.exprElem(x.X)
			}
		}
	}
	call, ok := unparen(rhs[0]).(*ast.CallExpr)
	if !ok {
		return cryptoType{}, false
	}
	results, ok := c.callResults(call)
	if !ok || i >= len(results) {
		return cryptoType{}, false
	}
	if results[i] == (cryptoType{}) {
		return cryptoType{}, false
	}
	return results[i], true
}

// callResults returns the declared result types of a tracked constructor, or
// of a function or method declared in this package.
func (c *fileCtx) callResults(call *ast.CallExpr) ([]cryptoType, bool) {
	fun := unparen(call.Fun)
	if id, ok := fun.(*ast.Ident); ok {
		if id.Obj != nil && id.Obj.Kind == ast.Var {
			res, ok := c.funcVar[id.Obj] // a variable holding a function literal
			return res, ok
		}
		// A package-level function; any other local of the same name shadows it.
		if id.Obj != nil && id.Obj.Kind != ast.Fun {
			return nil, false
		}
		res, ok := c.facts.funcResult[id.Name]
		return res, ok
	}
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	if st := c.structOf(sel.X); st != "" {
		if path, name, foreign := strings.Cut(st, "\x00"); foreign {
			other := c.facts.others[path]
			if other == nil || !ast.IsExported(sel.Sel.Name) {
				return nil, false
			}
			res, ok := other.funcResult[name+"."+sel.Sel.Name]
			return res, ok
		}
		res, ok := c.facts.funcResult[st+"."+sel.Sel.Name]
		return res, ok
	}
	pkg, ok := c.pkgOf(sel.X)
	if !ok {
		return nil, false
	}
	// A function of another package of the same module, read from its declaration.
	if other := c.facts.others[pkg]; other != nil && ast.IsExported(sel.Sel.Name) {
		res, ok := other.funcResult[sel.Sel.Name]
		return res, ok
	}
	byFunc, ok := constructorResults[pkg]
	if !ok {
		return nil, false
	}
	res, ok := byFunc[sel.Sel.Name]
	return res, ok
}

// exprType resolves the crypto key type of a value expression.
func (c *fileCtx) exprType(e ast.Expr) (cryptoType, bool) {
	switch x := unparen(e).(type) {
	case *ast.Ident:
		if t, ok := c.identType[x]; ok {
			return t, true
		}
		if x.Obj == nil {
			return cryptoType{}, false
		}
		t, ok := c.symType[x.Obj]
		return t, ok
	case *ast.StarExpr: // (*pk) for pk **ecdsa.PrivateKey: the written type already lost its stars
		return c.exprType(x.X)
	case *ast.UnaryExpr:
		if x.Op == token.ARROW {
			return c.exprElem(x.X) // <-ch
		}
		return c.exprType(x.X)
	case *ast.TypeAssertExpr:
		if x.Type == nil { // v.(type) in a type switch
			return cryptoType{}, false
		}
		return c.typeExpr(x.Type)
	case *ast.SelectorExpr:
		// A field of a struct value, such as s.key or s.keys.signing.
		st := c.structOf(x.X)
		if st == "" {
			return cryptoType{}, false
		}
		if t, ok := c.facts.field(st, x.Sel.Name); ok {
			return t, true
		}
		// A field declared with a type parameter: Holder[*ecdsa.PrivateKey].Key.
		if idx, ok := c.facts.fieldParam[st][x.Sel.Name]; ok {
			if base, ok := unparen(x.X).(*ast.Ident); ok && base.Obj != nil && idx < len(c.symArgs[base.Obj]) {
				return c.typeExpr(c.symArgs[base.Obj][idx])
			}
		}
		return cryptoType{}, false
	case *ast.IndexExpr:
		return c.exprElem(x.X)
	case *ast.CallExpr:
		res, ok := c.callResults(x)
		if !ok || len(res) != 1 || res[0] == (cryptoType{}) {
			return cryptoType{}, false
		}
		return res[0], true
	}
	return cryptoType{}, false
}

// structName reads the type name off a method receiver (T or *T).
func structName(e ast.Expr) string {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}
