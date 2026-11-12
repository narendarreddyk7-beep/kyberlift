package agree

import (
	"crypto/elliptic"
	"math/big"
)

// Pre-crypto/ecdh key agreement done by hand with crypto/elliptic.
func Shared(x, y *big.Int, priv []byte) []byte {
	sx, _ := elliptic.P256().ScalarMult(x, y, priv) // want: go-elliptic-curve
	return sx.Bytes()
}
