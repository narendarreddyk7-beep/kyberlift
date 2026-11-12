package generic

import "crypto"

// A type parameter constrained to crypto.Signer: the concrete algorithm is
// chosen by the caller and is not knowable here.
func SignWith[T crypto.Signer](k T, d []byte) ([]byte, error) {
	return k.Sign(nil, d, crypto.SHA256)
}
