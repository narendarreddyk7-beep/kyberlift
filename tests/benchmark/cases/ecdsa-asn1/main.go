package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
)

func main() {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // want: go-ecdsa-keygen, go-elliptic-curve
	d := sha512.Sum384([]byte("release.tar.gz"))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, d[:]) // want: go-ecdsa-sign
	_ = ecdsa.VerifyASN1(&key.PublicKey, d[:], sig)  // want: go-ecdsa-sign
}
