package hostkeys

import "golang.org/x/crypto/ssh"

// Host key algorithms are signature algorithms; no rule covers this field.
func Config(cb ssh.HostKeyCallback) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:              "deploy",
		HostKeyCallback:   cb,
		HostKeyAlgorithms: []string{"rsa-sha2-512", "ssh-ed25519"}, // want: go-ssh-hostkey-algorithms
	}
}
