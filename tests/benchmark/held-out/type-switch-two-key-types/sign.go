package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
)

func Sign(key any, digest, msg []byte) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return k.Sign(rand.Reader, digest, crypto.SHA256) // want: go-ecdsa-sign
	case ed25519.PrivateKey:
		return ed25519.Sign(k, msg), nil // want: go-ed25519-sign
	default:
		return nil, errors.New("unsupported key")
	}
}
