package kem

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

type Keys struct {
	pq  *mlkem.DecapsulationKey768
	cls *ecdh.PrivateKey
}

func New() (*Keys, error) {
	pq, err := mlkem.GenerateKey768() // want: go-mlkem
	if err != nil {
		return nil, err
	}
	cls, err := ecdh.X25519().GenerateKey(rand.Reader) // want: go-ecdh-curve
	if err != nil {
		return nil, err
	}
	return &Keys{pq: pq, cls: cls}, nil
}

func (k *Keys) Encapsulate(peer *ecdh.PublicKey) (shared, ct, cls []byte, err error) {
	shared, ct = k.pq.EncapsulationKey().Encapsulate() // want: go-mlkem-method
	cls, err = k.cls.ECDH(peer)                        // want: go-ecdh-agree
	return
}
