package server

import "crypto/tls"

func Config(legacyClients bool) *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if legacyClients {
		groups = append(groups, tls.CurveP256)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: groups} // want: go-tls-explicit-pq-groups
}
