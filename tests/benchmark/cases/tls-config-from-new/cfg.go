package cfg

import "crypto/tls"

func Config() *tls.Config {
	c := new(tls.Config)
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = []tls.CurveID{tls.CurveP384} // want: go-tls-explicit-classical-groups
	return c
}
