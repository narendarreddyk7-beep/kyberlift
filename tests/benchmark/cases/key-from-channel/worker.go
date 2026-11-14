package worker

import (
	"crypto"
	"crypto/ed25519"
)

func Run(keys <-chan ed25519.PrivateKey, msg []byte) []byte {
	k := <-keys
	sig, _ := k.Sign(nil, msg, crypto.Hash(0)) // want: go-ed25519-sign
	return sig
}
