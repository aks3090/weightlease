package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/policy"
)

var ctx = context.Background()

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

// start opens both services from files, as the real commands do.
func start(t *testing.T, dir string) (broker, custodian string, stop func()) {
	t.Helper()
	open := func(role string, edit func(*Config)) (*Service, *httptest.Server) {
		c, err := LoadConfig(filepath.Join(dir, role, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		if edit != nil {
			edit(c)
		}
		s, err := Open(c)
		if err != nil {
			t.Fatal(err)
		}
		return s, httptest.NewServer(s.Handler())
	}
	bs, bh := open(RoleBroker, nil)
	cs, ch := open(RoleCustodian, func(c *Config) { c.BrokerURL = bh.URL })
	return bh.URL, ch.URL, func() { bh.Close(); ch.Close(); bs.Close(); cs.Close() }
}

func exercise(t *testing.T, o InitOptions) {
	t.Helper()
	if err := Init(ctx, o); err != nil {
		t.Fatal(err)
	}
	b, c, stop := start(t, o.Dir)
	guest := GuestOptions{Dir: filepath.Join(o.Dir, "guest"), Broker: b, Custodian: c}
	if err := Guest(ctx, guest); check.Of(err) != check.NoPolicy {
		t.Fatalf("before any policy: %v", err)
	}
	for _, name := range []string{"1-inventory.json", "2-policy.json"} {
		st, err := ReadStatement(filepath.Join(o.Dir, "statements", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := Send(ctx, st, c, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := Guest(ctx, guest); err != nil {
		t.Fatalf("approved guest: %v", err)
	}
	st, err := Revoke(filepath.Join(o.Dir, "owner", "owner.key"), policy.Revocation{Kind: "model", Value: demoModel, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Send(ctx, st, c, b); err != nil {
		t.Fatal(err)
	}
	stop()

	guest.Broker, guest.Custodian, stop = start(t, o.Dir)
	defer stop()
	if err := Guest(ctx, guest); check.Of(err) != check.Revoked {
		t.Fatalf("after revocation and restart: %v", err)
	}
}

func TestDeploymentLifecycleSurvivesRestart(t *testing.T) {
	exercise(t, InitOptions{Dir: filepath.Join(t.TempDir(), "d"), BrokerURL: "http://unused", TTL: time.Minute})
}

// Runs against a real Vault dev server. CI provides one.
func TestDeploymentWithVaultCustody(t *testing.T) {
	addr, token := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" {
		t.Skip("VAULT_ADDR is not set")
	}
	// Mounting twice fails, and another package's tests may have done it.
	req, err := http.NewRequest("POST", addr+"/v1/sys/mounts/transit", strings.NewReader(`{"type":"transit"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := InitOptions{Dir: filepath.Join(t.TempDir(), "d"), BrokerURL: "http://unused", TTL: time.Minute,
		Vault: &VaultConfig{Addr: addr, TokenFile: tokenFile, TransitKey: "deployment"}}
	exercise(t, o)

	var shares map[string]string
	b, err := os.ReadFile(filepath.Join(o.Dir, "custodian", "shares.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &shares); err != nil || !strings.HasPrefix(shares[demoKey], "vault:") {
		t.Fatalf("customer share is not stored Vault-wrapped: %v", err)
	}
}

func TestGuestRetriesOutagesButNotDenials(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := Init(ctx, InitOptions{Dir: dir, BrokerURL: "http://unused", TTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	b, c, stop := start(t, dir)
	defer stop()
	target, err := url.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	proxy := httputil.NewSingleHostReverseProxy(target)
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	defer flaky.Close()
	err = Guest(ctx, GuestOptions{Dir: filepath.Join(dir, "guest"), Broker: flaky.URL, Custodian: c, Wait: time.Minute})
	if check.Of(err) != check.NoPolicy {
		t.Fatalf("got %v, want the %s denial that follows the outage", err, check.NoPolicy)
	}
	// One failed challenge, then one challenge and one denied release.
	if got := calls.Load(); got != 3 {
		t.Fatalf("broker saw %d requests, want 3", got)
	}
}

func TestInitNeverOverwritesKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	o := InitOptions{Dir: dir, BrokerURL: "http://unused", TTL: time.Minute}
	if err := Init(ctx, o); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "owner", "owner.key"))
	if err != nil {
		t.Fatal(err)
	}
	if Init(ctx, o) == nil {
		t.Fatal("second init succeeded")
	}
	after, err := os.ReadFile(filepath.Join(dir, "owner", "owner.key"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("second init changed the owner key")
	}
}

func TestHealthFailsWithTheLedger(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := Init(ctx, InitOptions{Dir: dir, BrokerURL: "http://unused", TTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(filepath.Join(dir, "broker", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	health := func() int {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
		return w.Code
	}
	if got := health(); got != http.StatusOK {
		t.Fatalf("healthy service reports %d", got)
	}
	s.Close()
	if _, err := s.ledger.Write([]byte("x")); err == nil {
		t.Fatal("write to a closed ledger succeeded")
	}
	if got := health(); got != http.StatusServiceUnavailable {
		t.Fatalf("service with a failed ledger reports %d", got)
	}
}
