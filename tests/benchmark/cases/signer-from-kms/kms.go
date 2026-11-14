package kms

import "crypto"

type remote interface {
	Signer(keyID string) (crypto.Signer, error)
}

// The key lives in a remote key service; its algorithm is not in the source.
func Sign(r remote, id string, d []byte) ([]byte, error) {
	s, err := r.Signer(id)
	if err != nil {
		return nil, err
	}
	return s.Sign(nil, d, crypto.SHA256)
}
