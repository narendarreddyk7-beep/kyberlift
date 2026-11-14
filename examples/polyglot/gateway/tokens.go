package gateway

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
)

// Signer signs session tokens.
type Signer struct {
	key *ecdsa.PrivateKey
}

// Sign returns an ECDSA signature over a digest.
func (s *Signer) Sign(digest []byte) ([]byte, error) {
	return s.key.Sign(rand.Reader, digest, crypto.SHA256)
}
