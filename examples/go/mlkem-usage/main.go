// Fixture: ML-KEM-768 (FIPS 203) via the Go standard library.
package main

import (
	"bytes"
	"crypto/mlkem"
	"fmt"
)

func main() {
	dk, err := mlkem.GenerateKey768() // want: go-mlkem
	if err != nil {
		panic(err)
	}
	ek, err := mlkem.NewEncapsulationKey768(dk.EncapsulationKey().Bytes()) // want: go-mlkem
	if err != nil {
		panic(err)
	}
	shared, ct := ek.Encapsulate() // want: go-mlkem-method
	got, err := dk.Decapsulate(ct) // want: go-mlkem-method
	fmt.Println(bytes.Equal(shared, got), err)
}
