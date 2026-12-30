package registry

import (
	"crypto"
	"crypto/ecdsa"
)

type entry struct {
	key *ecdsa.PrivateKey
}

func Sign(m map[string]entry, id string, d []byte) ([]byte, error) {
	return m[id].key.Sign(nil, d, crypto.SHA256) // want: go-ecdsa-sign
}
