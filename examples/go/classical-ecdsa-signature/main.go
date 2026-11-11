// Fixture: classical ECDSA signatures over P-256.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

func main() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want: go-ecdsa-keygen, go-elliptic-curve
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256([]byte("synthetic message"))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:]) // want: go-ecdsa-sign
	if err != nil {
		panic(err)
	}
	fmt.Println(ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig)) // want: go-ecdsa-sign
}
