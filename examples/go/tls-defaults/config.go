// Fixture: TLS configuration relying on Go's default key exchange groups.
package tlsconf

import "crypto/tls"

func Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13} // want: go-tls-default-groups
}
