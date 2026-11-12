package sign

import (
	"crypto"
	"crypto/ecdsa"
)

func load() *ecdsa.PrivateKey { return nil }

// The receiver's type comes from a function declared in this file, which the
// scanner does not follow.
func Sign(d []byte) ([]byte, error) {
	return load().Sign(nil, d, crypto.SHA256) // want: go-ecdsa-sign
}
