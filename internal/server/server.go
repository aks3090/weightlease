// Package server runs the broker and the custodian as standalone services.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/broker"
	"github.com/aks3090/weightlease/internal/custodian"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
	"github.com/aks3090/weightlease/internal/sim"
)

const (
	RoleBroker    = "broker"
	RoleCustodian = "custodian"
)

// Config describes one service. File names are relative to the config file.
type Config struct {
	Role      string         `json:"role"`
	Listen    string         `json:"listen"`
	Ledger    string         `json:"ledger"`
	LedgerKey string         `json:"ledger_key_file"`
	Shares    string         `json:"shares_file"`
	Owner     sign.PublicKey `json:"owner"`
	Platform  sign.PublicKey `json:"platform"`

	// SimulatedRoots is required. GPU evidence is only implemented in
	// simulated form, so there is no configuration that trusts real GPUs.
	SimulatedRoots string `json:"simulated_roots_file"`

	// Custodian only.
	BrokerURL    string `json:"broker_url,omitempty"`
	BrokerLogKey string `json:"broker_log_key,omitempty"`

	// Vault, if set, means Shares holds Vault-wrapped shares.
	Vault *VaultConfig `json:"vault,omitempty"`

	dir string
}

type VaultConfig struct {
	Addr       string `json:"addr"`
	TokenFile  string `json:"token_file"`
	TransitKey string `json:"transit_key"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{dir: filepath.Dir(path)}
	if err := sign.Decode(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	switch {
	case c.Role != RoleBroker && c.Role != RoleCustodian:
		return nil, fmt.Errorf("%s: role must be %q or %q", path, RoleBroker, RoleCustodian)
	case c.SimulatedRoots == "":
		return nil, fmt.Errorf("%s: simulated_roots_file is required", path)
	case c.Role == RoleCustodian && (c.BrokerURL == "" || c.BrokerLogKey == ""):
		return nil, fmt.Errorf("%s: a custodian needs broker_url and broker_log_key", path)
	}
	return c, nil
}

func (c *Config) path(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(c.dir, name)
}

func (c *Config) readJSON(name string, v any) error {
	b, err := os.ReadFile(c.path(name))
	if err != nil {
		return err
	}
	if err := sign.Decode(b, v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (c *Config) verifier() (*attest.Verifier, error) {
	var r sim.Roots
	if err := c.readJSON(c.SimulatedRoots, &r); err != nil {
		return nil, err
	}
	amd, gpu, err := r.Load()
	if err != nil {
		return nil, err
	}
	slog.Warn("trusting SIMULATED hardware roots: attestation proves nothing about real machines")
	return &attest.Verifier{AMDRoots: amd, GPURoots: gpu, Now: time.Now}, nil
}

func (c *Config) store() (keys.Store, error) {
	if c.Vault == nil {
		var shares map[string][]byte
		if err := c.readJSON(c.Shares, &shares); err != nil {
			return nil, err
		}
		m := &keys.MemStore{}
		return m, m.Import(shares)
	}
	token, err := os.ReadFile(c.path(c.Vault.TokenFile))
	if err != nil {
		return nil, err
	}
	var wrapped map[string]string
	if err := c.readJSON(c.Shares, &wrapped); err != nil {
		return nil, err
	}
	v := &keys.VaultStore{Addr: c.Vault.Addr, Token: strings.TrimSpace(string(token)), TransitKey: c.Vault.TransitKey}
	v.Import(wrapped)
	return v, nil
}

// Service is a broker or custodian without its listener.
type Service struct {
	handler http.Handler
	ledger  *ledger.Ledger
}

// Open loads a service's files and replays its ledger.
func Open(c *Config) (*Service, error) {
	v, err := c.verifier()
	if err != nil {
		return nil, err
	}
	store, err := c.store()
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(c.path(c.LedgerKey))
	if err != nil {
		return nil, err
	}
	signer, err := note.NewSigner(strings.TrimSpace(string(key)))
	if err != nil {
		return nil, err
	}
	if c.Ledger == "" {
		return nil, errors.New("a ledger path is required")
	}
	l, err := ledger.Open(c.path(c.Ledger), signer)
	if err != nil {
		return nil, err
	}
	h, err := c.handler(v, store, l)
	if err != nil {
		l.Close()
		return nil, err
	}
	return &Service{handler: h, ledger: l}, nil
}

func (c *Config) handler(v *attest.Verifier, store keys.Store, l *ledger.Ledger) (http.Handler, error) {
	state := &policy.State{Owner: c.Owner, Platform: c.Platform}
	if c.Role == RoleBroker {
		b, err := broker.New(v, state, l, store)
		if err != nil {
			return nil, err
		}
		return b.Handler(), nil
	}
	logKey, err := note.NewVerifier(c.BrokerLogKey)
	if err != nil {
		return nil, err
	}
	cu, err := custodian.New(custodian.Config{Verifier: v, State: state, Journal: l, Store: store,
		LogKey: logKey, Log: api.NewClient(c.BrokerURL)})
	if err != nil {
		return nil, err
	}
	return cu.Handler(), nil
}

// Handler serves the API and /healthz. Health fails once the ledger has failed,
// because only a restart, which re-reads the file, can recover from that.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", s.handler)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if s.ledger.Err() != nil {
			http.Error(w, "ledger failed", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	return mux
}

func (s *Service) Close() error { return s.ledger.Close() }

// Run serves c until ctx is done, then drains in-flight requests.
func Run(ctx context.Context, c *Config) error {
	s, err := Open(c)
	if err != nil {
		return err
	}
	defer s.Close()
	srv := &http.Server{Addr: c.Listen, Handler: s.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	slog.Info("serving", "role", c.Role, "listen", c.Listen, "ledger_records", len(s.ledger.Records()))
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(drain)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
