package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	rk, _ := rsa.GenerateKey(rand.Reader, 3072)              // want: go-rsa-keygen
	_, _ = rk.Sign(rand.Reader, nil, crypto.SHA256)          // want: go-rsa-sign
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want: go-ecdsa-keygen, go-elliptic-curve
	_, _ = ek.Sign(rand.Reader, nil, crypto.SHA256)          // want: go-ecdsa-sign
}
