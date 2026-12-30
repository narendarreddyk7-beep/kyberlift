package transport

import "heldout4.test/ecdh-key-in-a-struct-of-another-package/handshake"

func Shared(s *handshake.Session) ([]byte, error) {
	return s.Priv.ECDH(s.Peer) // want: go-ecdh-agree
}
