package mac

import (
	"crypto/hmac"
	"crypto/sha256"
)

// Hashes and HMAC are not broken by Shor's algorithm; nothing to report.
func Tag(key, d []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(d)
	return m.Sum(nil)
}
