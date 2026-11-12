package main

import "crypto/mlkem"

func main() {
	dk, _ := mlkem.GenerateKey768() // want: go-mlkem
	ek := dk.EncapsulationKey()
	shared, ct := ek.Encapsulate() // want: go-mlkem-method
	again, _ := dk.Decapsulate(ct) // want: go-mlkem-method
	_, _ = shared, again
}
