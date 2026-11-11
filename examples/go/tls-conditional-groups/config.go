// Fixture: key exchange groups assigned after the tls.Config value is created.
package tlsconf

import "crypto/tls"

// Conditional keeps Go's default groups unless legacy is set, so both the
// literal and the assignment describe a possible configuration.
func Conditional(legacy bool) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13} // want: go-tls-default-groups
	if legacy {
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256} // want: go-tls-explicit-classical-groups
	}
	return cfg
}

// Harden receives its configuration as a parameter: the other fields of that
// configuration, including MaxVersion, are not visible here.
func Harden(cfg *tls.Config) {
	cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} // want: go-tls-explicit-classical-groups
}

// Capped pins classical groups and then caps the protocol at TLS 1.2, where
// hybrid key exchange cannot be negotiated.
func Capped() *tls.Config {
	cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}} // want: go-tls-explicit-classical-groups
	cfg.MaxVersion = tls.VersionTLS12
	return cfg
}
