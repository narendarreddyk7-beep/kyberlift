package sign

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
)

func Sign(key *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, nil) // want: go-rsa-sign
}

func Verify(pub *rsa.PublicKey, digest, sig []byte) error {
	return rsa.VerifyPSS(pub, crypto.SHA256, digest, sig, nil) // want: go-rsa-sign
}
