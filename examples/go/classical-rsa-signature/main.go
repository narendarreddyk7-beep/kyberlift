// Fixture: classical RSA signatures. Synthetic test key generated at runtime.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
)

func main() {
	key, err := rsa.GenerateKey(rand.Reader, 2048) // want: go-rsa-keygen
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256([]byte("synthetic message"))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:]) // want: go-rsa-sign
	if err != nil {
		panic(err)
	}
	err = rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig) // want: go-rsa-sign
	fmt.Println("verified:", err == nil)
}
