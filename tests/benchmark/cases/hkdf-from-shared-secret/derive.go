package derive

// Key derivation from a shared secret is not itself quantum-vulnerable; the
// agreement that produced the secret is. Nothing should be reported here.

import (
	"crypto/hkdf"
	"crypto/sha256"
)

func Derive(secret []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, nil, "app", 32)
}
