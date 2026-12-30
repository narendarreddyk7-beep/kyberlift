package app

import (
	"crypto"

	"heldout.test/function-of-another-package/keys"
)

func Sign(d []byte) ([]byte, error) {
	return keys.Load().Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
}
