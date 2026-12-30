package main

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"os"

	"heldout4.test/signer-loaded-by-another-package/keystore"
)

func main() {
	k, err := keystore.LoadSigner(os.Args[1])
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256([]byte(os.Args[2]))
	sig, _ := k.Sign(rand.Reader, h[:], crypto.SHA256) // want: go-ecdsa-sign
	os.Stdout.Write(sig)
}
