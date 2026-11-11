package tlsconf

import "crypto/tls"

// ClientConfig returns the client-side TLS configuration.
func ClientConfig(serverName string) *tls.Config {
	cfg := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS13}
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256} // want: go-tls-explicit-classical-groups
	return cfg
}
