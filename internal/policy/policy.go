// Package policy decides whether verified claims may receive a key.
//
// Policy lives outside the sealed container and is versioned separately, so an
// owner can change who may open a model without re-encrypting it.
package policy

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/google/go-sev-guest/kds"

	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/sign"
)

const (
	KindPolicy     = "model-policy"
	KindInventory  = "inventory"
	KindRevocation = "revocation"

	MaxTTL = time.Hour
)

type TCB struct {
	Bootloader uint8 `json:"bootloader"`
	TEE        uint8 `json:"tee"`
	SNP        uint8 `json:"snp"`
	Microcode  uint8 `json:"microcode"`
}

func (t TCB) parts() kds.TCBParts {
	return kds.TCBParts{BlSpl: t.Bootloader, TeeSpl: t.TEE, SnpSpl: t.SNP, UcodeSpl: t.Microcode}
}

// Model is signed by the model owner.
type Model struct {
	ModelID      string   `json:"model_id"`
	Version      uint64   `json:"version"`
	KeyID        string   `json:"key_id"`
	Measurements []string `json:"measurements"`
	MinTCB       TCB      `json:"min_tcb"`
	Sites        []string `json:"sites"`
	MinGPUs      int      `json:"min_gpus"`
	TTLSeconds   int      `json:"ttl_seconds"`
}

func (m *Model) TTL() time.Duration { return time.Duration(m.TTLSeconds) * time.Second }

func (m *Model) validate() error {
	switch {
	case m.ModelID == "" || m.KeyID == "":
		return fmt.Errorf("model_id and key_id are required")
	case m.Version == 0:
		return fmt.Errorf("version must be positive")
	case len(m.Measurements) == 0 || len(m.Sites) == 0:
		return fmt.Errorf("measurements and sites must not be empty")
	case m.MinGPUs < 1:
		return fmt.Errorf("min_gpus must be at least 1")
	case m.TTLSeconds <= 0 || m.TTLSeconds > int(MaxTTL/time.Second):
		return fmt.Errorf("ttl_seconds must be in (0, %d]", int(MaxTTL/time.Second))
	}
	return nil
}

// Inventory is signed by the platform operator. It turns "a genuine chip" into
// "a chip we installed, at this site, wired to these GPUs".
type Inventory struct {
	Version uint64 `json:"version"`
	Hosts   []Host `json:"hosts"`
}

type Host struct {
	ChipID string   `json:"chip_id"`
	Site   string   `json:"site"`
	GPUs   []string `json:"gpus"`
}

// Revocation is permanent and may be signed by either party.
type Revocation struct {
	Kind   string `json:"kind"` // "chip", "gpu", "measurement" or "model"
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// ErrInForce means a statement is valid but changes nothing.
var ErrInForce = errors.New("statement is already in force")

// State is a fold over signed statements. Callers provide locking.
type State struct {
	Owner, Platform sign.PublicKey
	Skip            check.Set

	models    map[string]*Model
	inventory Inventory
	hosts     map[string]Host
	gpuHost   map[string]string
	revoked   map[[2]string]string
}

// Apply verifies and applies one statement, leaving State unchanged on error.
func (s *State) Apply(st sign.Statement) error {
	switch st.Kind {
	case KindPolicy:
		return s.applyPolicy(st)
	case KindInventory:
		return s.applyInventory(st)
	case KindRevocation:
		return s.applyRevocation(st)
	}
	return fmt.Errorf("unknown statement kind %q", st.Kind)
}

func (s *State) applyPolicy(st sign.Statement) error {
	if err := s.Owner.Verify(st, s.Skip); err != nil {
		return err
	}
	var m Model
	if err := sign.Decode(st.Payload, &m); err != nil {
		return err
	}
	if err := m.validate(); err != nil {
		return err
	}
	if cur := s.models[m.ModelID]; cur != nil {
		if reflect.DeepEqual(cur, &m) {
			return ErrInForce
		}
		if m.Version <= cur.Version && !s.Skip[check.PolicyRollback] {
			return check.Deny(check.PolicyRollback, "policy v%d for %s is not newer than v%d", m.Version, m.ModelID, cur.Version)
		}
	}
	if s.models == nil {
		s.models = map[string]*Model{}
	}
	s.models[m.ModelID] = &m
	return nil
}

func (s *State) applyInventory(st sign.Statement) error {
	if err := s.Platform.Verify(st, s.Skip); err != nil {
		return err
	}
	var inv Inventory
	if err := sign.Decode(st.Payload, &inv); err != nil {
		return err
	}
	if reflect.DeepEqual(s.inventory, inv) {
		return ErrInForce
	}
	if inv.Version <= s.inventory.Version {
		return check.Deny(check.PolicyRollback, "inventory v%d is not newer than v%d", inv.Version, s.inventory.Version)
	}
	hosts, gpus := map[string]Host{}, map[string]string{}
	for _, h := range inv.Hosts {
		if _, dup := hosts[h.ChipID]; dup || h.ChipID == "" {
			return fmt.Errorf("inventory has an empty or duplicate chip %q", h.ChipID)
		}
		hosts[h.ChipID] = h
		for _, g := range h.GPUs {
			if _, dup := gpus[g]; dup || g == "" {
				return fmt.Errorf("inventory has an empty or duplicate GPU %q", g)
			}
			gpus[g] = h.ChipID
		}
	}
	s.hosts, s.gpuHost, s.inventory = hosts, gpus, inv
	return nil
}

func (s *State) applyRevocation(st sign.Statement) error {
	if err := s.Owner.Verify(st, s.Skip); err != nil && s.Platform.Verify(st, s.Skip) != nil {
		return err
	}
	var r Revocation
	if err := sign.Decode(st.Payload, &r); err != nil {
		return err
	}
	if !slices.Contains([]string{"chip", "gpu", "measurement", "model"}, r.Kind) || r.Value == "" {
		return fmt.Errorf("invalid revocation %q %q", r.Kind, r.Value)
	}
	key := [2]string{r.Kind, r.Value}
	if _, done := s.revoked[key]; done {
		return ErrInForce
	}
	if s.revoked == nil {
		s.revoked = map[[2]string]string{}
	}
	s.revoked[key] = r.Reason
	return nil
}

func (s *State) checkRevoked(kind, value string) error {
	if reason, ok := s.revoked[[2]string{kind, value}]; ok && !s.Skip[check.Revoked] {
		return check.Deny(check.Revoked, "%s %.16s: %s", kind, value, reason)
	}
	return nil
}

// Authorize applies the current policy for modelID to verified claims.
func (s *State) Authorize(modelID string, c *attest.Claims) (*Model, error) {
	m := s.models[modelID]
	if m == nil {
		return nil, check.Deny(check.NoPolicy, "no policy for model %q", modelID)
	}
	for _, r := range [][2]string{{"model", modelID}, {"chip", c.ChipID}, {"measurement", c.Measurement}} {
		if err := s.checkRevoked(r[0], r[1]); err != nil {
			return nil, err
		}
	}
	if !s.Skip[check.Measurement] && !slices.Contains(m.Measurements, c.Measurement) {
		return nil, check.Deny(check.Measurement, "launch measurement %.16s is not approved", c.Measurement)
	}
	if !s.Skip[check.GuestPolicy] {
		if c.Debug {
			return nil, check.Deny(check.GuestPolicy, "guest allows host debugging")
		}
		if c.MigrationMA {
			return nil, check.Deny(check.GuestPolicy, "guest allows a migration agent")
		}
		if c.VMPL != 0 {
			return nil, check.Deny(check.GuestPolicy, "report requested from VMPL%d, want VMPL0", c.VMPL)
		}
	}
	// The launch level matters too: updating firmware does not repair a guest
	// that may have been compromised while it ran on the old one.
	for name, tcb := range map[string]kds.TCBParts{"reported": c.ReportedTCB, "committed": c.CommittedTCB, "launch": c.LaunchTCB} {
		if !s.Skip[check.MinTCB] && !kds.TCBPartsLE(m.MinTCB.parts(), tcb) {
			return nil, check.Deny(check.MinTCB, "%s firmware level is below the policy minimum", name)
		}
	}
	host, known := s.hosts[c.ChipID]
	if !s.Skip[check.Enrolled] && !known {
		return nil, check.Deny(check.Enrolled, "chip %.16s is genuine but not in inventory", c.ChipID)
	}
	if known && !s.Skip[check.Site] && !slices.Contains(m.Sites, host.Site) {
		return nil, check.Deny(check.Site, "site %q is outside the policy", host.Site)
	}
	return m, s.authorizeGPUs(m, c)
}

func (s *State) authorizeGPUs(m *Model, c *attest.Claims) error {
	seen := map[string]bool{}
	for _, g := range c.GPUs {
		if err := s.checkRevoked("gpu", g.DeviceID); err != nil {
			return err
		}
		if seen[g.DeviceID] {
			return check.Deny(check.GPUCount, "GPU %s presented twice", g.DeviceID)
		}
		seen[g.DeviceID] = true
		if !s.Skip[check.GPUMode] && g.CCMode != "on" {
			return check.Deny(check.GPUMode, "GPU %s confidential mode is %q", g.DeviceID, g.CCMode)
		}
		owner, enrolled := s.gpuHost[g.DeviceID]
		if !s.Skip[check.Enrolled] && !enrolled {
			return check.Deny(check.Enrolled, "GPU %s is not in inventory", g.DeviceID)
		}
		if !s.Skip[check.Pairing] && enrolled && owner != c.ChipID {
			return check.Deny(check.Pairing, "GPU %s belongs to a different host", g.DeviceID)
		}
	}
	if len(c.GPUs) < m.MinGPUs {
		return check.Deny(check.GPUCount, "%d GPUs attested, policy needs %d", len(c.GPUs), m.MinGPUs)
	}
	return nil
}
