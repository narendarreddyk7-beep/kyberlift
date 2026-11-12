package server

import "crypto/tls"

// The groups are chosen in one function and the config is built in another.
func groups() []tls.CurveID { return []tls.CurveID{tls.CurveP256} } // want: go-tls-explicit-classical-groups

func Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups()} // want: go-tls-unresolved-groups
}
