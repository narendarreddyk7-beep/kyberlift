package legacy

import "crypto/tls"

// TLS 1.2 cipher suites name the key exchange directly. Kyberlift has no rule
// for cipher suites, only for the key exchange group list.
func Config() *tls.Config {
	return &tls.Config{ // want: go-tls-default-groups
		MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, // want: go-tls-cipher-suite
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,       // want: go-tls-cipher-suite
		},
	}
}
