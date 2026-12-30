package closure

import (
	"crypto"
	"crypto/ed25519"
)

func Sign(seed, msg []byte) ([]byte, error) {
	key := func() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed) } // want: go-ed25519-keygen
	return key().Sign(nil, msg, crypto.Hash(0))                              // want: go-ed25519-sign
}
