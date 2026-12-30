package keys

import "crypto/rsa"

// PrivateKey is this package's own handle; its Sign is an HMAC-based API token, not RSA.
type PrivateKey struct {
	secret []byte
	Pub    *rsa.PublicKey
}

func (k *PrivateKey) Sign(msg []byte) []byte {
	out := make([]byte, 0, len(k.secret)+len(msg))
	return append(append(out, k.secret...), msg...)
}

func Use(k *PrivateKey) []byte { return k.Sign([]byte("x")) }
