package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
)

type Issuer struct{ key *ecdsa.PrivateKey }

func (i Issuer) Sign(claims []byte) ([]byte, error) {
	var signer crypto.Signer = i.key
	d := sha256.Sum256(claims)
	return signer.Sign(rand.Reader, d[:], crypto.SHA256) // want: go-ecdsa-sign
}
