package unwrap

import (
	"crypto"
	"crypto/rsa"
)

// The key arrives as an empty interface and is narrowed with a type assertion.
func Sign(v any, d []byte) ([]byte, error) {
	k := v.(*rsa.PrivateKey)
	return k.Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
}
