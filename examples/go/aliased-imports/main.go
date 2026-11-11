// Fixture: aliased, blank and shadowed imports.
package main

import (
	"crypto"
	sig "crypto/ecdsa"
	_ "crypto/ed25519" // want: go-import-only
	"crypto/elliptic"
	"crypto/rand"
	stdrsa "crypto/rsa"
	"crypto/sha256"
	secure "crypto/tls"
	"fmt"
)

type fake struct{}

func (fake) SignPSS() string { return "shadowed, not crypto/rsa" }

func shadowed() string {
	stdrsa := fake{}
	return stdrsa.SignPSS()
}

func main() {
	digest := sha256.Sum256([]byte("synthetic"))
	rk, _ := stdrsa.GenerateKey(rand.Reader, 2048)                              // want: go-rsa-keygen
	_, _ = stdrsa.SignPSS(rand.Reader, rk, crypto.SHA256, digest[:], nil)       // want: go-rsa-sign
	ek, _ := sig.GenerateKey(elliptic.P384(), rand.Reader)                      // want: go-ecdsa-keygen, go-elliptic-curve
	_, _ = sig.SignASN1(rand.Reader, ek, digest[:])                             // want: go-ecdsa-sign
	cfg := &secure.Config{CurvePreferences: []secure.CurveID{secure.CurveP384}} // want: go-tls-explicit-classical-groups
	fmt.Println(cfg != nil, shadowed())
}
