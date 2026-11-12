package embed

import (
	"crypto"
	"crypto/ecdsa"
)

type base struct{ key *ecdsa.PrivateKey }

type Service struct {
	base
}

func (s Service) Sign(d []byte) ([]byte, error) {
	return s.key.Sign(nil, d, crypto.SHA256) // want: go-ecdsa-sign
}
