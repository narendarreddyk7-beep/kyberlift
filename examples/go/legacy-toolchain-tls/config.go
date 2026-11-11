// Fixture: default TLS groups in a module whose go.mod declares go 1.22.
package tlsconf

import "crypto/tls"

func Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12} // want: go-tls-default-groups
}
