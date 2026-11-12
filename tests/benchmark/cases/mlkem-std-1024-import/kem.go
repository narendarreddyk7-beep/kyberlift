package kem

import "crypto/mlkem"

func Peer(b []byte) (*mlkem.EncapsulationKey1024, error) {
	return mlkem.NewEncapsulationKey1024(b) // want: go-mlkem
}
