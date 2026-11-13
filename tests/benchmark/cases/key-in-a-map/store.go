package store

import (
	"crypto"
	"crypto/ed25519"
)

func Sign(keys map[string]ed25519.PrivateKey, id string, msg []byte) []byte {
	k := keys[id]
	return k.Sign(nil, msg, crypto.Hash(0)) // want: go-ed25519-sign
}
