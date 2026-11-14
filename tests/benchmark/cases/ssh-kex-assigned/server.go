package server

import "golang.org/x/crypto/ssh"

// The list is assigned to the field after the literal, not written inside it.
func Config() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{}
	cfg.KeyExchanges = []string{"ecdh-sha2-nistp256"} // want: go-ssh-kex
	return cfg
}
