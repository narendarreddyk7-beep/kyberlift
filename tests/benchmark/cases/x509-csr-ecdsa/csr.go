package csr

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
)

func Request(key *ecdsa.PrivateKey) ([]byte, error) {
	tmpl := &x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA384} // want: go-x509-sigalg
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)               // want: go-x509-create
}
