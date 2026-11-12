package kem

import (
	"crypto/rand"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

func Keys() (*mlkem768.PublicKey, *mlkem768.PrivateKey, error) {
	return mlkem768.GenerateKeyPair(rand.Reader) // want: go-circl-mlkem
}
