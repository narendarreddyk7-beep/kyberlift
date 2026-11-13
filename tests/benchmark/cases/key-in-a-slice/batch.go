package batch

import (
	"crypto"
	"crypto/rsa"
)

func SignAll(keys []*rsa.PrivateKey, d []byte) {
	for _, k := range keys {
		_, _ = k.Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
	}
}
