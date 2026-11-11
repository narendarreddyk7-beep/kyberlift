// Fixture: explicit hybrid post-quantum TLS key exchange with classical fallback.
package tlsconf

import "crypto/tls"

func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, // want: go-tls-explicit-pq-groups
	}
}
