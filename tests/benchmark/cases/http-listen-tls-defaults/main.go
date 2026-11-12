package main

// TLS through net/http with no tls.Config: the server uses Go's default key
// exchange groups. Nothing here imports crypto/tls.

import "net/http"

func main() {
	_ = http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", nil) // want: go-tls-default-groups
}
