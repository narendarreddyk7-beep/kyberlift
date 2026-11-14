package store

import (
	"crypto"
	"crypto/rsa"
)

type Keys interface {
	Signing() *rsa.PrivateKey
}

// The interface method's declared result says what the key is.
func Sign(k Keys, d []byte) ([]byte, error) {
	return k.Signing().Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
}
