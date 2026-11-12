package server

import "crypto/tls"

func Config(prefs []tls.CurveID) *tls.Config {
	return &tls.Config{CurvePreferences: prefs} // want: go-tls-unresolved-groups
}
