// Fixture: identifiers that merely look like algorithm names. No findings expected.
package main

import "fmt"

type RSA struct{ Name string }

type signer struct{}

func (signer) SignPKCS1v15() string    { return "not cryptography" }
func (signer) ECDH(peer string) string { return peer }

type config struct{ CurvePreferences []int }

func ECDSA() string { return "Eastern Car Dealers Sales Association" }

func main() {
	rsa := signer{}
	tls := struct{ Config config }{}
	tls.Config.CurvePreferences = []int{1, 2}
	fmt.Println(RSA{Name: "Royal Society of Arts"}, rsa.SignPKCS1v15(), rsa.ECDH("x"), ECDSA(), tls)
}
