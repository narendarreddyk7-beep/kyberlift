package keys

import "crypto/rsa"

type local struct{}

func (local) GenerateKey(int) error { return nil }

// The package is used for a type only; the call below is on a local variable
// that shadows the import, so it is not an RSA operation.
func Size(k *rsa.PublicKey) int { return k.Size() }

func Make() error {
	rsa := local{}
	return rsa.GenerateKey(2048)
}
