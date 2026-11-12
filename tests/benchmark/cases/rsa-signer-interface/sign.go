package sign

// Signing through the crypto.Signer method: the operation is real, but the
// receiver's type is only known with type information.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func Sign(key *rsa.PrivateKey, msg []byte) ([]byte, error) {
	d := sha256.Sum256(msg)
	return key.Sign(rand.Reader, d[:], crypto.SHA256) // want: go-rsa-sign
}
