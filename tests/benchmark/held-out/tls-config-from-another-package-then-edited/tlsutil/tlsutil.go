package tlsutil

import "crypto/tls"

func Base() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12} // want: go-tls-default-groups
}
