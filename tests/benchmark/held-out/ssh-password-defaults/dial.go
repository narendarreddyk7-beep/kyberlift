package dial

import "golang.org/x/crypto/ssh"

// Password authentication and library-default key exchange. The defaults
// depend on the x/crypto version, so nothing can be stated from this file.
func Config(password string, cb ssh.HostKeyCallback) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            "deploy",
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: cb,
	}
}
