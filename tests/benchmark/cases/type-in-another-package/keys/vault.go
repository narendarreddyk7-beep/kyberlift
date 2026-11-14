package keys

import "crypto/rsa"

// Vault is used from the app package, one directory up.
type Vault struct {
	Signing *rsa.PrivateKey
}
