package handshake

import "crypto/ecdh"

type Session struct {
	Priv *ecdh.PrivateKey
	Peer *ecdh.PublicKey
}
