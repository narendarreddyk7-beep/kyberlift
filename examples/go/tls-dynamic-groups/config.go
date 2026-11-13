// Fixture: key exchange groups computed at runtime (not statically resolvable).
package tlsconf

import (
	"crypto/tls"
	"os"
)

func groups() []tls.CurveID {
	if os.Getenv("FIXTURE_LEGACY") != "" {
		return []tls.CurveID{tls.CurveP256} // want: go-tls-explicit-classical-groups
	}
	return nil
}

func Config() *tls.Config {
	return &tls.Config{CurvePreferences: groups()} // want: go-tls-unresolved-groups
}
