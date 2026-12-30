package sign

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
)

// The key's algorithm is decided by the DER data; only the parse is a known operation.
func Sign(der, digest []byte) ([]byte, error) {
	k, err := x509.ParsePKCS8PrivateKey(der) // want: go-x509-parse-key
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return s.Sign(rand.Reader, digest, crypto.SHA256)
}
