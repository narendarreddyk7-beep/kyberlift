package cache

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"sync"
)

type Cache[K comparable, V any] struct {
	mu sync.Mutex
	m  map[K]V
}

func (c *Cache[K, V]) Get(k K) V {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[k]
}

func SignFor(keys *Cache[string, *rsa.PrivateKey], tenant string, digest []byte) ([]byte, error) {
	return keys.Get(tenant).Sign(rand.Reader, digest, crypto.SHA256) // want: go-rsa-sign
}
