package sw

import (
	"crypto"
	"crypto/rsa"
)

// The key type is narrowed by a type switch.
func Sign(v any, d []byte) ([]byte, error) {
	switch k := v.(type) {
	case *rsa.PrivateKey:
		return k.Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
	default:
		return nil, nil
	}
}
