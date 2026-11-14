package ring

import (
	"crypto"
	"crypto/rsa"
)

type slot struct {
	key *rsa.PrivateKey
}

func SignAll(slots []slot, d []byte) {
	for _, s := range slots {
		s.key.Sign(nil, d, crypto.SHA256) // want: go-rsa-sign
	}
}
