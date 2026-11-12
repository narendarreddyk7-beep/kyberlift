package server

import "crypto/tls"

func Config() *tls.Config {
	return &tls.Config{
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}, // want: go-tls-explicit-pq-groups
	}
}
