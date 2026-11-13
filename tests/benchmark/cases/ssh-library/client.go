package client

// x/crypto/ssh negotiates its own key exchange and host key algorithms,
// entirely separate from crypto/tls. No rules exist for it.

import "golang.org/x/crypto/ssh"

func Config(signer ssh.Signer) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: "deploy",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, // want: go-ssh-publickey-auth
		Config: ssh.Config{
			KeyExchanges: []string{"curve25519-sha256"}, // want: go-ssh-kex
		},
	}
}
