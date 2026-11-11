// Fixture: syntactically invalid Go. want-parse-error
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
)

func sign(key *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest) // want: go-rsa-sign
}

func broken( {
	x := := 3
