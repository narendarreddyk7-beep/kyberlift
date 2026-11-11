// Fixture: symmetric cryptography only (AES-256-GCM, SHA-256).
// These must not be reported as quantum-vulnerable public-key usage.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

func main() {
	key := sha256.Sum256([]byte("synthetic key material"))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	fmt.Println(len(gcm.Seal(nil, nonce, []byte("synthetic"), nil)))
}
