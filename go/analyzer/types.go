package main

// Syntactic type tracking for cryptographic key values.
//
// Operations are often reached through a method rather than a package function:
// key.Sign(...) instead of rsa.SignPKCS1v15(...). Resolving the receiver needs
// the type of `key`. A full type checker (go/types) would need every dependency
// of the scanned module to be present, which would make findings depend on
// whether `go mod download` had been run; the scanner must stay parse-only and
// deterministic. So this file tracks types syntactically, within one file, from
// the places a type is written down: declarations, parameters, receivers,
// struct fields, and the documented result of a constructor.
//
// It is deliberately incomplete. A symbol whose type cannot be read off the
// source is simply not tracked, and no finding is produced for it.

import "go/ast"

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
// *rsa.PrivateKey, or a slice/array of either.
func (c *fileCtx) typeExpr(e ast.Expr) (cryptoType, bool) {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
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

// indexTypes fills symType, fieldType and recvType. Called once per file.
func (c *fileCtx) indexTypes() {
	// Struct fields first: a receiver's field type may be needed by any function.
	for _, d := range c.file.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, sp := range gd.Specs {
			ts, ok := sp.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok || st.Fields == nil {
				continue
			}
			for _, fld := range st.Fields.List {
				t, ok := c.typeExpr(fld.Type)
				if !ok {
					continue
				}
				for _, name := range fld.Names {
					if c.fieldType[ts.Name.Name] == nil {
						c.fieldType[ts.Name.Name] = map[string]cryptoType{}
					}
					c.fieldType[ts.Name.Name][name.Name] = t
				}
			}
		}
	}

	// Receivers and parameters carry written-down types.
	for _, d := range c.file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fd.Recv != nil {
			for _, fld := range fd.Recv.List {
				if name := structName(fld.Type); name != "" {
					for _, n := range fld.Names {
						if n.Obj != nil {
							c.recvType[n.Obj] = name
						}
					}
				}
				if t, ok := c.typeExpr(fld.Type); ok {
					for _, n := range fld.Names {
						if n.Obj != nil {
							c.symType[n.Obj] = t
						}
					}
				}
			}
		}
		if fd.Type.Params != nil {
			for _, fld := range fd.Type.Params.List {
				t, ok := c.typeExpr(fld.Type)
				if !ok {
					continue
				}
				for _, n := range fld.Names {
					if n.Obj != nil {
						c.symType[n.Obj] = t
					}
				}
			}
		}
	}

	// Declarations and assignments inside and outside function bodies.
	ast.Inspect(c.file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if name.Obj == nil {
					continue
				}
				if t, ok := c.typeExpr(x.Type); ok {
					c.symType[name.Obj] = t
					continue
				}
				if t, ok := c.valueType(x.Values, i, len(x.Names)); ok {
					c.symType[name.Obj] = t
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Obj == nil {
					continue
				}
				if t, ok := c.valueType(x.Rhs, i, len(x.Lhs)); ok {
					c.symType[id.Obj] = t
				}
			}
		}
		return true
	})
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

// callResults returns the declared result types of a tracked constructor.
func (c *fileCtx) callResults(call *ast.CallExpr) ([]cryptoType, bool) {
	sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	pkg, ok := c.pkgOf(sel.X)
	if !ok {
		return nil, false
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
		if x.Obj == nil {
			return cryptoType{}, false
		}
		t, ok := c.symType[x.Obj]
		return t, ok
	case *ast.UnaryExpr:
		return c.exprType(x.X)
	case *ast.SelectorExpr:
		// A field of the receiver, such as i.key.
		id, ok := unparen(x.X).(*ast.Ident)
		if !ok || id.Obj == nil {
			return cryptoType{}, false
		}
		if st, ok := c.recvType[id.Obj]; ok {
			if t, ok := c.fieldType[st][x.Sel.Name]; ok {
				return t, true
			}
		}
		return cryptoType{}, false
	case *ast.CallExpr:
		res, ok := c.callResults(x)
		if !ok || len(res) != 1 {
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
