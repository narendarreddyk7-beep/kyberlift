package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"

	"heldout4.test/key-from-a-store-of-another-package/certs"
)

func Sign(k *rsa.PrivateKey, digest []byte) ([]byte, error) {
	store := certs.New(k)
	return store.Key().Sign(rand.Reader, digest, crypto.SHA256) // want: go-rsa-sign
}
