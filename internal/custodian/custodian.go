// Package custodian is the customer-operated half of the key release protocol.
//
// It trusts the platform for availability only. It verifies the hardware
// evidence itself, applies its own copy of the policy, and refuses to act on
// any release the platform has not committed to a public, append-only log.
package custodian

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/gate"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
)

// LogSource proves that one state of the platform's log extends another.
type LogSource interface {
	Consistency(ctx context.Context, old, size int64) (tlog.TreeProof, error)
}

type Config struct {
	Verifier *attest.Verifier
	State    *policy.State
	Journal  *ledger.Ledger // the customer's own audit trail
	Store    keys.Store
	LogKey   note.Verifier // the platform log's public key
	Log      LogSource
}

type Custodian struct {
	Config
	gate    *gate.Gate
	metrics *api.Metrics

	headMu sync.Mutex
	head   ledger.Head // newest platform log state seen
}

// New replays the customer's journal to recover policy, revocations and the
// newest platform checkpoint, so a restart does not forget a split view.
func New(cfg Config) (*Custodian, error) {
	c := &Custodian{Config: cfg, gate: gate.New(cfg.Verifier, cfg.State), metrics: api.NewMetrics("custodian")}
	for i, raw := range cfg.Journal.Records() {
		var r api.Record
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("journal record %d: %w", i, err)
		}
		switch {
		case r.Statement != nil:
			if err := cfg.State.Apply(*r.Statement); err != nil {
				return nil, fmt.Errorf("replay journal record %d: %w", i, err)
			}
		case r.Witness != nil:
			h, err := ledger.ParseCheckpoint(r.Witness, cfg.LogKey)
			if err != nil {
				return nil, fmt.Errorf("journal record %d: %w", i, err)
			}
			c.head = h
		}
	}
	return c, nil
}

func (c *Custodian) Publish(st sign.Statement) (*api.Ack, error) {
	return c.gate.Publish(c.Journal, st)
}

// Release returns the customer's key share for a release the platform has
// already logged.
func (c *Custodian) Release(ctx context.Context, req *api.CustodyRequest) (resp *api.CustodyResponse, err error) {
	start := time.Now()
	defer func() { c.metrics.Observe(start, err) }()

	claims, err := c.gate.Admit(req.Evidence, req.Session, req.Session.CustodianNonce)
	if err != nil {
		return nil, err
	}
	var rec api.Record
	if err := sign.Decode(req.Record, &rec); err != nil || rec.Lease == nil {
		return nil, check.Deny(check.LeaseMatch, "record is not a lease")
	}
	if err := c.verifyLogged(ctx, req); err != nil {
		return nil, err
	}
	c.gate.Mu.Lock()
	m, err := c.authorize(req.Session.ModelID, rec.Lease, claims)
	c.gate.Mu.Unlock()
	if err != nil {
		return nil, err
	}
	share, err := c.Store.Share(ctx, m.KeyID)
	if err != nil {
		return nil, err
	}
	idx, err := c.commit(req, rec.Lease, claims)
	if err != nil {
		return nil, err
	}
	if err := c.Journal.Sync(idx); err != nil {
		return nil, err
	}
	sealed, err := keys.SealShare(req.Session.KEMKey, keys.RoleCustomer, req.Record, share)
	if err != nil {
		return nil, err
	}
	return &api.CustodyResponse{SealedShare: sealed}, nil
}

func (c *Custodian) commit(req *api.CustodyRequest, l *api.Lease, claims *attest.Claims) (int64, error) {
	raw, err := json.Marshal(api.Record{Custody: &api.Custody{
		LeaseID: l.ID, RecordHash: api.RecordHash(req.Record), Checkpoint: req.Proof.Checkpoint}})
	if err != nil {
		return 0, err
	}
	c.gate.Mu.Lock()
	defer c.gate.Mu.Unlock()
	if _, err := c.authorize(req.Session.ModelID, l, claims); err != nil {
		return 0, err
	}
	return c.Journal.Write(raw)
}

// authorize applies the customer's policy and checks that the platform's
// logged account of this release is true.
func (c *Custodian) authorize(modelID string, l *api.Lease, claims *attest.Claims) (*policy.Model, error) {
	m, err := c.State.Authorize(modelID, claims)
	if err != nil {
		return nil, err
	}
	if c.State.Skip[check.LeaseMatch] {
		return m, nil
	}
	want := api.NewLease(m, claims, l.IssuedAt)
	switch {
	case l.PolicyVersion != want.PolicyVersion:
		return nil, check.Deny(check.LeaseMatch, "platform used policy v%d, customer has v%d", l.PolicyVersion, want.PolicyVersion)
	case l.ModelID != want.ModelID, l.KeyID != want.KeyID, l.ChipID != want.ChipID,
		l.Measurement != want.Measurement, l.Binding != want.Binding,
		l.TTLSeconds != want.TTLSeconds, !slices.Equal(l.GPUs, want.GPUs):
		return nil, check.Deny(check.LeaseMatch, "logged lease does not describe this release")
	}
	return m, nil
}

func (c *Custodian) verifyLogged(ctx context.Context, req *api.CustodyRequest) error {
	skip := c.Verifier.Skip
	h, err := ledger.ParseCheckpoint(req.Proof.Checkpoint, c.LogKey)
	if err != nil {
		return check.Deny(check.LogInclusion, "checkpoint: %v", err)
	}
	if !skip[check.LogInclusion] {
		if req.Proof.Index < 0 || req.Proof.Index >= h.Size ||
			tlog.CheckRecord(req.Proof.Hashes, h.Size, h.Hash, req.Proof.Index, tlog.RecordHash(req.Record)) != nil {
			return check.Deny(check.LogInclusion, "release is not in the platform's log")
		}
	}
	if skip[check.LogConsistency] {
		return nil
	}
	if err := c.advance(ctx, h, req.Proof.Checkpoint); err != nil {
		return err
	}
	// Whatever happens to this release, its checkpoint must not be forgotten.
	return c.Journal.SyncAll()
}

// advance moves the witnessed head to h, or proves h is an ancestor of it.
// The first head ever seen is trusted. Accepted heads are journaled in order
// but are durable only after a sync.
func (c *Custodian) advance(ctx context.Context, h ledger.Head, checkpoint []byte) error {
	witness, err := json.Marshal(api.Record{Witness: checkpoint})
	if err != nil {
		return err
	}
	for {
		c.headMu.Lock()
		cur := c.head
		c.headMu.Unlock()

		if cur.Size > 0 {
			old, new := cur, h
			if h.Size < cur.Size {
				old, new = h, cur
			}
			if old.Size == new.Size {
				if old.Hash != new.Hash {
					return check.Deny(check.LogConsistency, "platform signed two different logs of size %d", h.Size)
				}
				return nil
			}
			p, err := c.Log.Consistency(ctx, old.Size, new.Size)
			if err != nil {
				return fmt.Errorf("consistency proof: %w", err)
			}
			if tlog.CheckTree(p, new.Size, new.Hash, old.Size, old.Hash) != nil {
				return check.Deny(check.LogConsistency, "platform log was rewritten between %d and %d", old.Size, new.Size)
			}
			if h.Size < cur.Size {
				return nil
			}
		}
		c.headMu.Lock()
		swapped := c.head == cur
		if swapped {
			if _, err = c.Journal.Write(witness); err == nil {
				c.head = h
			}
		}
		c.headMu.Unlock()
		if swapped {
			return err
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(errors.New("log head is contended"), err)
		}
	}
}

func (c *Custodian) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/challenge", api.Handle(func(context.Context, *struct{}) (*api.Challenge, error) {
		return &api.Challenge{Nonce: c.gate.Challenge()}, nil
	}))
	mux.HandleFunc("POST /v1/release", api.Handle(c.Release))
	mux.HandleFunc("POST /v1/statements", api.Handle(func(_ context.Context, st *sign.Statement) (*api.Ack, error) {
		return c.Publish(*st)
	}))
	mux.Handle("GET /metrics", c.metrics.Handler())
	return mux
}
