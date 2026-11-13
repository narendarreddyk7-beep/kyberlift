package clone

import "crypto/tls"

// The configuration is cloned from a base and then narrowed.
func Narrow(base *tls.Config) *tls.Config {
	c := base.Clone()
	c.CurvePreferences = []tls.CurveID{tls.X25519} // want: go-tls-explicit-classical-groups
	return c
}
