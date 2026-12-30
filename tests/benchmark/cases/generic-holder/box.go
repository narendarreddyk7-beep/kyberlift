package box

import (
	"crypto"
	"crypto/ecdsa"
)

type Holder[T any] struct {
	Key T
}

// The key sits in a field of a generic struct instantiated with a key type.
func Sign(h Holder[*ecdsa.PrivateKey], d []byte) ([]byte, error) {
	return h.Key.Sign(nil, d, crypto.SHA256) // want: go-ecdsa-sign
}
