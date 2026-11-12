package agree

import (
	"crypto/ecdh"
	"crypto/rand"
)

func Shared(peer []byte) ([]byte, error) {
	curve := ecdh.X25519() // want: go-ecdh-curve
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub, err := curve.NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub) // want: go-ecdh-agree
}
