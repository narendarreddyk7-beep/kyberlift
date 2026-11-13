package alias

import (
	"crypto"
	"crypto/rsa"
)

type Signing = *rsa.PrivateKey

func Sign(k Signing, d []byte) ([]byte, error) {
	return k.Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
}
