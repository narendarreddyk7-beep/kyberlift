package client

import "crypto/tls"

func Strict(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256} // want: go-tls-explicit-classical-groups
	return cfg
}
