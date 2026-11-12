package client

import (
	"crypto/tls"
	"net/http"
)

func New() *http.Client {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // want: go-tls-explicit-classical-groups
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}
