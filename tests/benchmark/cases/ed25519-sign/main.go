package main

import (
	"crypto/ed25519"
	"crypto/rand"
)

func main() {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader) // want: go-ed25519-keygen
	sig := ed25519.Sign(priv, []byte("manifest"))    // want: go-ed25519-sign
	_ = ed25519.Verify(pub, []byte("manifest"), sig) // want: go-ed25519-sign
}
