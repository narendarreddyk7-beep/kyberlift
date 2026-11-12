package main

import (
	"crypto"
	"crypto/rand"
	cr "crypto/rsa"
)

func sign(k *cr.PrivateKey, d []byte) ([]byte, error) {
	return cr.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d) // want: go-rsa-sign
}

func main() {}
