package keys

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

type Ring struct {
	byID map[string]*rsa.PrivateKey
}

func (r *Ring) SignPSS(id string, digest []byte) ([]byte, error) {
	return rsa.SignPSS(rand.Reader, r.byID[id], crypto.SHA256, digest, nil) // want: go-rsa-sign
}

func (r *Ring) Unwrap(id string, ct []byte) ([]byte, error) {
	return r.byID[id].Decrypt(rand.Reader, ct, &rsa.OAEPOptions{Hash: crypto.SHA256}) // want: go-rsa-encrypt
}

func Hash(b []byte) [32]byte { return sha256.Sum256(b) }
