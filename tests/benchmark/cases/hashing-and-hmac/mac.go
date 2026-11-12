package mac

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha3"
)

func Tag(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func Digest(msg []byte) [32]byte { return sha3.Sum256(msg) }
