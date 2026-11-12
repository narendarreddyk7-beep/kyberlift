package main

import "golang.org/x/crypto/curve25519"

func main() {
	var priv [32]byte
	pub, _ := curve25519.X25519(priv[:], curve25519.Basepoint) // want: go-x25519
	_ = pub
}
