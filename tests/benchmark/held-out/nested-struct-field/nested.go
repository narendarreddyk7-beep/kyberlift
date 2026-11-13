package nested

import (
	"crypto"
	"crypto/ecdsa"
)

type keys struct{ signing *ecdsa.PrivateKey }

type Service struct {
	keys keys
}

// Two named fields deep, with no embedding.
func (s *Service) Sign(d []byte) ([]byte, error) {
	return s.keys.signing.Sign(nil, d, crypto.SHA256) // want: go-ecdsa-sign
}
