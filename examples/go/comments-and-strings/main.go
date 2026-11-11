// Fixture: RSA is mentioned only in comments and strings.
// Historically this service called rsa.GenerateKey(rand.Reader, 2048) and
// tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}.
package main

import "fmt"

/*
   import "crypto/rsa"
   sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest)
*/

const help = `Use "crypto/rsa" and call rsa.SignPKCS1v15 or ecdsa.Sign to sign.`

func main() {
	fmt.Println(help, "rsa.EncryptOAEP(...)", "crypto/ecdh")
}
