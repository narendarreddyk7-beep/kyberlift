package load

import (
	"crypto"
	"crypto/x509"
)

// The key type comes from the documented result of an x509 parse function;
// crypto/rsa is never imported in this file.
func Sign(der, d []byte) ([]byte, error) {
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, err
	}
	return key.Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
}
