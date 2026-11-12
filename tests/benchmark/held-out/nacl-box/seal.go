package seal

// nacl/box is X25519 + XSalsa20-Poly1305. The key agreement is quantum-
// vulnerable, but the package name does not mention X25519.

import "golang.org/x/crypto/nacl/box"

func Keys() ([]byte, error) {
	pub, priv, err := box.GenerateKey(nil) // want: go-nacl-box-keygen
	_, _ = pub, priv
	return nil, err
}
