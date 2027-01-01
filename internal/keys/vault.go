package keys

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// VaultStore keeps shares wrapped by a HashiCorp Vault Transit key. The wrap
// key never leaves Vault, and plaintext shares are never cached: losing access
// to the Transit key stops new releases at once, while running leases end at
// their TTL.
type VaultStore struct {
	Addr, Token, TransitKey string
	Client                  *http.Client // nil uses a client with a 2s timeout

	mu      sync.RWMutex
	wrapped map[string]string
}

var vaultClient = &http.Client{Timeout: 2 * time.Second}

func (v *VaultStore) call(ctx context.Context, op, field string, in map[string]string) (string, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	u, err := url.JoinPath(v.Addr, "v1", "transit", op, url.PathEscape(v.TransitKey))
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", v.Token)
	c := v.Client
	if c == nil {
		c = vaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("vault %s: %w", op, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vault %s: %s", op, resp.Status)
	}
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", fmt.Errorf("vault %s: %w", op, err)
	}
	s, ok := out.Data[field].(string)
	if !ok {
		return "", fmt.Errorf("vault %s: response has no %s", op, field)
	}
	return s, nil
}

func aad(keyID string) string {
	return base64.StdEncoding.EncodeToString([]byte("weightlease/share/" + keyID))
}

// Create generates a share, wraps it in Vault and returns the plaintext once
// so the caller can seal a model with it.
func (v *VaultStore) Create(ctx context.Context, keyID string) ([]byte, error) {
	share := make([]byte, ShareSize)
	rand.Read(share)
	ct, err := v.call(ctx, "encrypt", "ciphertext", map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(share), "associated_data": aad(keyID),
	})
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.wrapped[keyID]; ok {
		return nil, fmt.Errorf("key %q already exists", keyID)
	}
	if v.wrapped == nil {
		v.wrapped = map[string]string{}
	}
	v.wrapped[keyID] = ct
	return share, nil
}

// Import adds wrapped shares, as returned by Export.
func (v *VaultStore) Import(wrapped map[string]string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.wrapped == nil {
		v.wrapped = map[string]string{}
	}
	maps.Copy(v.wrapped, wrapped)
}

// Export returns the wrapped shares. They are useless without Vault.
func (v *VaultStore) Export() map[string]string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return maps.Clone(v.wrapped)
}

func (v *VaultStore) Share(ctx context.Context, keyID string) ([]byte, error) {
	v.mu.RLock()
	ct, ok := v.wrapped[keyID]
	v.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown key %q", keyID)
	}
	pt, err := v.call(ctx, "decrypt", "plaintext", map[string]string{"ciphertext": ct, "associated_data": aad(keyID)})
	if err != nil {
		return nil, err
	}
	share, err := base64.StdEncoding.DecodeString(pt)
	if err != nil || len(share) != ShareSize {
		return nil, fmt.Errorf("vault decrypt: unexpected plaintext")
	}
	return share, nil
}
