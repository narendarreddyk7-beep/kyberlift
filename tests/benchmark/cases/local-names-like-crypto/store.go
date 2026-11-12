package store

// Identifiers that look like crypto APIs, without any crypto import.

type keystore struct{}

func (keystore) GenerateKey(int) error { return nil }
func (keystore) Sign([]byte) []byte    { return nil }

func Run() {
	rsa := keystore{}
	_ = rsa.GenerateKey(2048)
	ecdsa := keystore{}
	_ = ecdsa.Sign(nil)
}
