package app

import "crypto/rsa"

// The type lives here; the operation is in signer.go. The scanner works one
// file at a time, so the receiver type is not available there.
type Vault struct {
	signing *rsa.PrivateKey
}
