// Package gateway terminates TLS for the made-up polyglot service.
package gateway

import "crypto/tls"

// Config pins the key exchange to classical curves.
func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
