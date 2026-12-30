package client

import (
	"crypto/rand"
	"crypto/rsa"

	"golang.org/x/crypto/ssh"
)

func Dial(addr string, hostKey ssh.PublicKey) (*ssh.Client, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072) // want: go-rsa-keygen
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            "deploy",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)}, // want: go-ssh-publickey-auth
		HostKeyCallback: ssh.FixedHostKey(hostKey),
	}
	return ssh.Dial("tcp", addr, cfg)
}
