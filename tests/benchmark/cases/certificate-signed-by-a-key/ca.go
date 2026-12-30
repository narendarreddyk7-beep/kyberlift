package ca

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
)

func Issue(tmpl, parent *x509.Certificate, pub any, k *ecdsa.PrivateKey) ([]byte, error) {
	return x509.CreateCertificate(rand.Reader, tmpl, parent, pub, k) // want: go-x509-create
}
