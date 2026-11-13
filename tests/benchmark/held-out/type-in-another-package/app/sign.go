package app

import (
	"crypto"

	"heldout.test/type-in-another-package/keys"
)

func Sign(v *keys.Vault, d []byte) ([]byte, error) {
	return v.Signing.Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
}
