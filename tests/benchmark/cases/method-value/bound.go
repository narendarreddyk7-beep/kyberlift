package bound

import (
	"crypto"
	"crypto/ecdsa"
	"io"
)

// The method is taken as a value and called later through the variable.
func Sign(k *ecdsa.PrivateKey, d []byte) ([]byte, error) {
	var sign func(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) = k.Sign // want: go-ecdsa-sign
	return sign(nil, d, crypto.SHA256)
}
