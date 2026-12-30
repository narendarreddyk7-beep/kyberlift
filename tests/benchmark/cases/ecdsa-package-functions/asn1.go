package asn1

import (
	"crypto/ecdsa"
	"crypto/rand"
)

func Sign(k *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, k, digest) // want: go-ecdsa-sign
}

func Verify(k *ecdsa.PublicKey, digest, sig []byte) bool {
	return ecdsa.VerifyASN1(k, digest, sig) // want: go-ecdsa-sign
}
