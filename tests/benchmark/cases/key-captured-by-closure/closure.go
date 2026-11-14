package closure

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
)

func Signer() (func([]byte) ([]byte, error), error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072) // want: go-rsa-keygen
	if err != nil {
		return nil, err
	}
	return func(d []byte) ([]byte, error) {
		return key.Sign(rand.Reader, d, crypto.SHA256) // want: go-rsa-sign
	}, nil
}
