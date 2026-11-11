// Fixture: classical ECDH key agreement.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
)

func main() {
	curve := ecdh.P256() // want: go-ecdh-curve
	alice, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	bob, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	s1, _ := alice.ECDH(bob.PublicKey()) // want: go-ecdh-agree
	s2, _ := bob.ECDH(alice.PublicKey()) // want: go-ecdh-agree
	fmt.Println(bytes.Equal(s1, s2))
}
