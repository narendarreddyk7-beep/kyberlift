package certs

import "crypto/rsa"

type Store struct {
	key *rsa.PrivateKey
}

func New(k *rsa.PrivateKey) *Store { return &Store{key: k} }

func (s *Store) Key() *rsa.PrivateKey { return s.key }
