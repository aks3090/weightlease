// Package keys handles split key-encryption keys and their delivery.
//
// A KEK is derived from two shares held by different organizations. Neither
// share alone reveals anything about the KEK, and they are combined only
// inside the attested guest.
package keys

import (
	"context"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"sync"
)

const (
	ShareSize = 32

	RolePlatform = "platform"
	RoleCustomer = "customer"
)

// KEM is X25519 + ML-KEM-768, so a recorded release stays sealed even if one
// of the two is later broken.
func KEM() hpke.KEM { return hpke.MLKEM768X25519() }

// DeriveKEK combines both shares. IDs are bound in so that shares cannot be
// reused across models or key generations.
func DeriveKEK(platform, customer []byte, modelID, keyID string) ([]byte, error) {
	if len(platform) != ShareSize || len(customer) != ShareSize {
		return nil, fmt.Errorf("key shares must be %d bytes", ShareSize)
	}
	ikm := append(append(make([]byte, 0, 2*ShareSize), platform...), customer...)
	info := fmt.Sprintf("weightlease/kek/v1|%d|%s|%s", len(modelID), modelID, keyID)
	return hkdf.Key(sha256.New, ikm, nil, info, 32)
}

func shareInfo(role string, record []byte) []byte {
	h := sha256.Sum256(record)
	return append([]byte("weightlease/share/v1|"+role+"|"), h[:]...)
}

// SealShare encrypts a share to the attested session key, bound to the exact
// ledger record that authorized it.
func SealShare(kemKey []byte, role string, record, share []byte) ([]byte, error) {
	pk, err := KEM().NewPublicKey(kemKey)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), shareInfo(role, record), share)
}

func OpenShare(sk hpke.PrivateKey, role string, record, sealed []byte) ([]byte, error) {
	return hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), shareInfo(role, record), sealed)
}

// Store returns one organization's share of a key.
type Store interface {
	Share(ctx context.Context, keyID string) ([]byte, error)
}

// MemStore keeps shares in process memory.
type MemStore struct {
	mu     sync.RWMutex
	shares map[string][]byte
}

func (m *MemStore) Create(keyID string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.shares[keyID]; ok {
		return nil, fmt.Errorf("key %q already exists", keyID)
	}
	if m.shares == nil {
		m.shares = map[string][]byte{}
	}
	s := make([]byte, ShareSize)
	rand.Read(s)
	m.shares[keyID] = s
	return s, nil
}

// Import adds previously created shares.
func (m *MemStore) Import(shares map[string][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shares == nil {
		m.shares = map[string][]byte{}
	}
	for id, s := range shares {
		if len(s) != ShareSize {
			return fmt.Errorf("share %q is %d bytes, want %d", id, len(s), ShareSize)
		}
		m.shares[id] = s
	}
	return nil
}

func (m *MemStore) Share(_ context.Context, keyID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.shares[keyID]
	if !ok {
		return nil, fmt.Errorf("unknown key %q", keyID)
	}
	return s, nil
}
