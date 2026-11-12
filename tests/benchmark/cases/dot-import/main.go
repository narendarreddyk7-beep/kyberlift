package main

import (
	"crypto/rand"
	. "crypto/rsa"
)

func main() {
	_, _ = GenerateKey(rand.Reader, 2048) // want: go-rsa-keygen
}
