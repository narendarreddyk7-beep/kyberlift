// Fixture: RSA-OAEP public-key encryption (not a signature).
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
)

func main() {
	key, err := rsa.GenerateKey(rand.Reader, 2048) // want: go-rsa-keygen
	if err != nil {
		panic(err)
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, []byte("synthetic"), nil) // want: go-rsa-encrypt
	if err != nil {
		panic(err)
	}
	pt, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, ct, nil) // want: go-rsa-encrypt
	fmt.Println(string(pt), err)
}
