package server

import (
	"crypto/tls"

	"heldout4.test/tls-config-from-another-package-then-edited/tlsutil"
)

func Config() *tls.Config {
	cfg := tlsutil.Base()
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP384} // want: go-tls-explicit-classical-groups
	return cfg
}
