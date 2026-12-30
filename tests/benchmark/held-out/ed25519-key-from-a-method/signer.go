package signer

import (
	"crypto"
	"crypto/ed25519"
)

type Signer struct {
	seed []byte
}

func (s *Signer) key() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(s.seed) // want: go-ed25519-keygen
}

func (s *Signer) Sign(msg []byte) ([]byte, error) {
	return s.key().Sign(nil, msg, crypto.Hash(0)) // want: go-ed25519-sign
}
