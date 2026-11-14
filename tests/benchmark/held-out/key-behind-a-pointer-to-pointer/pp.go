package pp

import (
	"crypto"
	"crypto/ecdsa"
)

func Sign(pk **ecdsa.PrivateKey, d []byte) ([]byte, error) {
	return (*pk).Sign(nil, d, crypto.SHA256) // want: go-ecdsa-sign
}
