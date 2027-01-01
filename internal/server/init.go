package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/go-sev-guest/kds"
	"golang.org/x/mod/sumdb/note"

	"github.com/aks3090/weightlease/internal/container"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
	"github.com/aks3090/weightlease/internal/sim"
)

const (
	demoModel = "demo-model"
	demoKey   = "k1"
	demoSite  = "us-west"
)

// InitOptions configures a demonstration deployment.
type InitOptions struct {
	Dir       string
	BrokerURL string        // where the custodian reaches the broker
	TTL       time.Duration // lease length
	Vault     *VaultConfig  // wraps the customer's share when set; its token file is copied
}

// Init plays every party's part in setting up a deployment on simulated
// hardware. It writes one directory per party, so each can be given only its
// own secrets:
//
//	broker/      platform service: log key, platform key share
//	custodian/   customer service: journal key, customer key share
//	guest/       simulated machine and the sealed model
//	owner/       signs policy and revocations
//	platform/    signs inventory and revocations
//	statements/  initial signed inventory and policy
//
// In production no single machine should ever hold all of these.
func Init(ctx context.Context, o InitOptions) error {
	dir := func(parts ...string) string { return filepath.Join(append([]string{o.Dir}, parts...)...) }
	if err := os.Mkdir(o.Dir, 0o700); err != nil {
		return err // refuses to overwrite an earlier deployment's keys
	}
	for _, d := range []string{"broker", "custodian", "guest", "owner", "platform", "statements"} {
		if err := os.Mkdir(dir(d), 0o700); err != nil {
			return err
		}
	}

	owner, err := newSigningKey(dir("owner", "owner.key"))
	if err != nil {
		return err
	}
	platform, err := newSigningKey(dir("platform", "platform.key"))
	if err != nil {
		return err
	}
	brokerLog, err := newLogKey(dir("broker", "ledger.key"), "platform-log")
	if err != nil {
		return err
	}
	if _, err := newLogKey(dir("custodian", "ledger.key"), "customer-journal"); err != nil {
		return err
	}

	image := sha512.Sum384([]byte("weightlease demo guest image"))
	fleet, err := sim.NewFleet(time.Now())
	if err != nil {
		return err
	}
	host, err := fleet.NewHost(image, kds.TCBParts{BlSpl: 4, SnpSpl: 22, UcodeSpl: 213}, 2)
	if err != nil {
		return err
	}
	saved, err := host.Marshal()
	if err != nil {
		return err
	}
	if err := os.WriteFile(dir("guest", "host.json"), saved, 0o600); err != nil {
		return err
	}
	for _, d := range []string{"broker", "custodian"} {
		if err := writeJSON(dir(d, "roots.json"), fleet.Roots()); err != nil {
			return err
		}
	}

	if err := createShares(ctx, o.Vault, dir); err != nil {
		return err
	}

	base := Config{Listen: ":8080", LedgerKey: "ledger.key", Shares: "shares.json", SimulatedRoots: "roots.json",
		Ledger: "ledger.log", Owner: owner.Public(), Platform: platform.Public()}
	b := base
	b.Role = RoleBroker
	if err := writeJSON(dir("broker", "config.json"), b); err != nil {
		return err
	}
	c := base
	c.Role, c.BrokerURL, c.BrokerLogKey = RoleCustodian, o.BrokerURL, brokerLog
	if o.Vault != nil {
		c.Vault = &VaultConfig{Addr: o.Vault.Addr, TransitKey: o.Vault.TransitKey, TokenFile: "vault-token"}
	}
	if err := writeJSON(dir("custodian", "config.json"), c); err != nil {
		return err
	}

	inventory, err := platform.Sign(policy.KindInventory, policy.Inventory{Version: 1, Hosts: []policy.Host{
		{ChipID: host.ID(), Site: demoSite, GPUs: host.GPUIDs()}}})
	if err != nil {
		return err
	}
	model, err := owner.Sign(policy.KindPolicy, policy.Model{ModelID: demoModel, Version: 1, KeyID: demoKey,
		Measurements: []string{hex.EncodeToString(image[:])}, MinTCB: policy.TCB{Bootloader: 4, SNP: 20, Microcode: 200},
		Sites: []string{demoSite}, MinGPUs: 2, TTLSeconds: int(o.TTL / time.Second)})
	if err != nil {
		return err
	}
	if err := writeJSON(dir("statements", "1-inventory.json"), inventory); err != nil {
		return err
	}
	return writeJSON(dir("statements", "2-policy.json"), model)
}

func newSigningKey(path string) (*sign.Key, error) {
	k, err := sign.Generate()
	if err != nil {
		return nil, err
	}
	b, err := k.Marshal()
	if err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, b, 0o600)
}

func newLogKey(path, name string) (verifier string, err error) {
	sk, vk, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return "", err
	}
	return vk, os.WriteFile(path, []byte(sk), 0o600)
}

// createShares makes both key shares and seals the demo model under them.
func createShares(ctx context.Context, v *VaultConfig, dir func(...string) string) error {
	var m keys.MemStore
	platform, err := m.Create(demoKey)
	if err != nil {
		return err
	}
	if err := writeJSON(dir("broker", "shares.json"), map[string][]byte{demoKey: platform}); err != nil {
		return err
	}
	customer, err := createCustomerShare(ctx, v, dir("custodian"))
	if err != nil {
		return err
	}
	kek, err := keys.DeriveKEK(platform, customer, demoModel, demoKey)
	if err != nil {
		return err
	}
	return sealDemoModel(dir("guest"), kek)
}

func createCustomerShare(ctx context.Context, v *VaultConfig, dir string) ([]byte, error) {
	if v == nil {
		var m keys.MemStore
		share, err := m.Create(demoKey)
		if err != nil {
			return nil, err
		}
		return share, writeJSON(filepath.Join(dir, "shares.json"), map[string][]byte{demoKey: share})
	}
	token, err := os.ReadFile(v.TokenFile)
	if err != nil {
		return nil, err
	}
	store := &keys.VaultStore{Addr: v.Addr, Token: string(bytes.TrimSpace(token)), TransitKey: v.TransitKey}
	share, err := store.Create(ctx, demoKey)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "vault-token"), token, 0o600); err != nil {
		return nil, err
	}
	return share, writeJSON(filepath.Join(dir, "shares.json"), store.Export())
}

// sealDemoModel writes a small random model and the digest of its plaintext.
func sealDemoModel(dir string, kek []byte) error {
	var names []string
	var data [][]byte
	for i := range 4 {
		t := make([]byte, 16<<10)
		rand.Read(t)
		names, data = append(names, fmt.Sprintf("model.layers.%d.weight", i)), append(data, t)
	}
	plain, err := container.EncodeSafetensors(names, data)
	if err != nil {
		return err
	}
	var out container.Buffer
	if err := container.Seal(&out, bytes.NewReader(plain), int64(len(plain)), demoModel, demoKey, kek, 4<<10, 0); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "model.sealed"), out.B, 0o600); err != nil {
		return err
	}
	sum := sha256.Sum256(plain)
	return os.WriteFile(filepath.Join(dir, "model.sha256"), []byte(hex.EncodeToString(sum[:])), 0o600)
}
