package agree

import (
	"crypto/ecdh"
	"crypto/rand"
)

func Shared(peer *ecdh.PublicKey) ([]byte, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader) // want: go-ecdh-curve
	if err != nil {
		return nil, err
	}
	return priv.ECDH(peer) // want: go-ecdh-agree
}
