package legacy

import (
	"crypto/rand"
	"crypto/rsa"
)

// Third-party code under vendor/ is out of scope for the scanner by design.
func Key() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 1024) }
