package app

import "crypto"

func (v Vault) Sign(digest []byte) ([]byte, error) {
	return v.signing.Sign(nil, digest, crypto.SHA256) // want: go-rsa-sign
}
