package cert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"
)

func SelfSigned() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048) // want: go-rsa-keygen
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "internal"},
		NotAfter:           time.Now().AddDate(10, 0, 0),
		SignatureAlgorithm: x509.SHA256WithRSA, // want: go-x509-sigalg
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key) // want: go-x509-create
}
