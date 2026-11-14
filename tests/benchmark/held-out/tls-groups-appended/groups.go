package groups

import "crypto/tls"

// The list starts empty and is built by append; the result is classical only.
func Config() *tls.Config {
	var groups []tls.CurveID
	groups = append(groups, tls.X25519, tls.CurveP256)
	return &tls.Config{CurvePreferences: groups} // want: go-tls-explicit-classical-groups
}
