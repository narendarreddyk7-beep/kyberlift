package agree

import (
	"crypto/ecdh"
	"crypto/rand"
)

func Ephemeral() (*ecdh.PrivateKey, error) {
	return ecdh.P384().GenerateKey(rand.Reader) // want: go-ecdh-curve
}
