package svc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
)

type Service struct {
	signingKey func() *ecdsa.PrivateKey
}

func (s *Service) Token(digest []byte) ([]byte, error) {
	return s.signingKey().Sign(rand.Reader, digest, crypto.SHA384) // want: go-ecdsa-sign
}
