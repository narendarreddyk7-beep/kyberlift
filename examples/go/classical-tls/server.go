// Fixture: TLS configuration that explicitly restricts key exchange to
// classical groups, which prevents Go's default hybrid post-quantum group.
package tlsconf

import "crypto/tls"

// ServerConfig returns the server-side TLS configuration.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{ // want: go-tls-explicit-classical-groups
			tls.X25519,
			tls.CurveP256,
		},
	}
}
