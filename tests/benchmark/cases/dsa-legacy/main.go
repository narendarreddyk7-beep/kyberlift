package main

import (
	"crypto/dsa"
	"crypto/rand"
)

func main() {
	var params dsa.Parameters
	_ = dsa.GenerateParameters(&params, rand.Reader, dsa.L2048N256) // want: go-dsa-keygen
	var priv dsa.PrivateKey
	priv.Parameters = params
	_ = dsa.GenerateKey(&priv, rand.Reader)                  // want: go-dsa-keygen
	_, _, _ = dsa.Sign(rand.Reader, &priv, []byte("digest")) // want: go-dsa-sign
}
