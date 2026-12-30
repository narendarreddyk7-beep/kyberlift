package groups

import "crypto/tls"

var byName = map[string]tls.CurveID{
	"x25519":         tls.X25519,
	"p256":           tls.CurveP256,
	"x25519mlkem768": tls.X25519MLKEM768,
}

func Config(names []string) *tls.Config {
	var groups []tls.CurveID
	for _, n := range names {
		groups = append(groups, byName[n])
	}
	return &tls.Config{CurvePreferences: groups} // want: go-tls-unresolved-groups
}
