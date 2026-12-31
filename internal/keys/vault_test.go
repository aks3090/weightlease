package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func vaultRequest(t *testing.T, method, path string, body any) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, os.Getenv("VAULT_ADDR")+path, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", os.Getenv("VAULT_TOKEN"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		t.Fatalf("%s %s: %s", method, path, resp.Status)
	}
}

// Runs against a real Vault dev server. CI provides one.
func TestVaultTransit(t *testing.T) {
	if os.Getenv("VAULT_ADDR") == "" {
		t.Skip("VAULT_ADDR is not set")
	}
	ctx := context.Background()
	vaultRequest(t, "POST", "/v1/sys/mounts/transit", map[string]string{"type": "transit"})
	vaultRequest(t, "POST", "/v1/transit/keys/custody", map[string]string{"type": "aes256-gcm96"})

	v := &VaultStore{Addr: os.Getenv("VAULT_ADDR"), Token: os.Getenv("VAULT_TOKEN"), TransitKey: "custody"}
	want, err := v.Create(ctx, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Share(ctx, "k1"); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("round trip failed: %v", err)
	}

	// Vault rotates the wrap key without touching stored shares.
	vaultRequest(t, "POST", "/v1/transit/keys/custody/rotate", nil)
	if got, err := v.Share(ctx, "k1"); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("after rotation: %v", err)
	}

	// A wrapped share is bound to its key ID.
	v.wrapped["k2"] = v.wrapped["k1"]
	if _, err := v.Share(ctx, "k2"); err == nil {
		t.Fatal("share was accepted under another key ID")
	}

	// Deleting the wrap key is the customer's kill switch.
	vaultRequest(t, "POST", "/v1/transit/keys/custody/config", map[string]bool{"deletion_allowed": true})
	vaultRequest(t, "DELETE", "/v1/transit/keys/custody", nil)
	if _, err := v.Share(ctx, "k1"); err == nil {
		t.Fatal("share survived deletion of its wrap key")
	}
}

func TestVaultFailuresNeverYieldAShare(t *testing.T) {
	short := base64.StdEncoding.EncodeToString([]byte("short"))
	for name, h := range map[string]http.HandlerFunc{
		"forbidden": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"not JSON":  func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>")) },
		"no data":   func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{}`)) },
		"short share": func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"data":{"plaintext":"` + short + `"}}`))
		},
	} {
		srv := httptest.NewServer(h)
		v := &VaultStore{Addr: srv.URL, TransitKey: "k", wrapped: map[string]string{"k1": "vault:v1:x"}}
		if s, err := v.Share(context.Background(), "k1"); err == nil {
			t.Errorf("%s: returned share %x", name, s)
		}
		srv.Close()
	}
}
