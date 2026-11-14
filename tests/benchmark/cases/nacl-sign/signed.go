package signed

import "golang.org/x/crypto/nacl/sign"

// nacl/sign is Ed25519 under another name; no rule covers the package.
func Wrap(msg []byte, key *[64]byte) []byte {
	return sign.Sign(nil, msg, key) // want: go-nacl-sign
}
