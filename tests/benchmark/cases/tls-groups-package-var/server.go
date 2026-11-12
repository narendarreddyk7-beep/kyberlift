package server

import "crypto/tls"

var groups = []tls.CurveID{tls.CurveP384}

func Config() *tls.Config {
	return &tls.Config{CurvePreferences: groups} // want: go-tls-explicit-classical-groups
}
