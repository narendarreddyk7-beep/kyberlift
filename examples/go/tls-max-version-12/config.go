// Fixture: TLS capped at 1.2, where hybrid key exchange cannot be negotiated.
package tlsconf

import "crypto/tls"

func Config() *tls.Config {
	return &tls.Config{ // want: go-tls-default-groups
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
}
