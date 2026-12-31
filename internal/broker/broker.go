// Package broker is the platform-operated half of the key release protocol.
package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/gate"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
)

type Broker struct {
	gate    *gate.Gate
	ledger  *ledger.Ledger
	store   keys.Store
	metrics *api.Metrics
	now     func() time.Time
}

// New rebuilds policy state by replaying the ledger, so a restart can never
// forget a revocation or accept an older policy.
func New(v *attest.Verifier, s *policy.State, l *ledger.Ledger, store keys.Store) (*Broker, error) {
	for i, raw := range l.Records() {
		var r api.Record
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("ledger record %d: %w", i, err)
		}
		if r.Statement != nil {
			if err := s.Apply(*r.Statement); err != nil {
				return nil, fmt.Errorf("replay ledger record %d: %w", i, err)
			}
		}
	}
	return &Broker{gate: gate.New(v, s), ledger: l, store: store, metrics: api.NewMetrics("broker"), now: v.Now}, nil
}

// Publish applies a signed policy, inventory or revocation. There is no admin
// credential: authority comes only from the statement's signatures.
func (b *Broker) Publish(st sign.Statement) (*api.Ack, error) { return b.gate.Publish(b.ledger, st) }

// Release returns the platform's key share, sealed to the attested guest.
func (b *Broker) Release(ctx context.Context, req *api.ReleaseRequest) (resp *api.ReleaseResponse, err error) {
	start := time.Now()
	defer func() { b.metrics.Observe(start, err) }()

	claims, err := b.gate.Admit(req.Evidence, req.Session, req.Session.BrokerNonce)
	if err != nil {
		return nil, err
	}
	// Fetch the share before taking the lock, because the store may be remote.
	// This first decision is only advisory.
	b.gate.Mu.Lock()
	m, err := b.gate.State.Authorize(req.Session.ModelID, claims)
	b.gate.Mu.Unlock()
	if err != nil {
		return nil, err
	}
	share, err := b.store.Share(ctx, m.KeyID)
	if err != nil {
		return nil, err
	}
	record, idx, err := b.commit(req.Session.ModelID, m.KeyID, claims)
	if err != nil {
		return nil, err
	}
	// Nothing leaves until the record of it is durable.
	if err := b.ledger.Sync(idx); err != nil {
		return nil, err
	}
	sealed, err := keys.SealShare(req.Session.KEMKey, keys.RolePlatform, record, share)
	if err != nil {
		return nil, err
	}
	cp, head, err := b.ledger.Checkpoint()
	if err != nil {
		return nil, err
	}
	proof, err := b.ledger.Inclusion(idx, head.Size)
	if err != nil {
		return nil, err
	}
	return &api.ReleaseResponse{Record: record, SealedShare: sealed,
		Proof: api.LogProof{Index: idx, Checkpoint: cp, Hashes: proof}}, nil
}

// commit is the ordering point. The decision and its log position are fixed
// under one lock, so a revocation logged earlier always wins.
func (b *Broker) commit(modelID, keyID string, claims *attest.Claims) ([]byte, int64, error) {
	b.gate.Mu.Lock()
	defer b.gate.Mu.Unlock()
	m, err := b.gate.State.Authorize(modelID, claims)
	if err != nil {
		return nil, 0, err
	}
	if m.KeyID != keyID {
		return nil, 0, errors.New("key rotated during release")
	}
	record, err := json.Marshal(api.Record{Lease: api.NewLease(m, claims, b.now())})
	if err != nil {
		return nil, 0, err
	}
	idx, err := b.ledger.Write(record)
	return record, idx, err
}

func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/challenge", api.Handle(func(context.Context, *struct{}) (*api.Challenge, error) {
		return &api.Challenge{Nonce: b.gate.Challenge()}, nil
	}))
	mux.HandleFunc("POST /v1/release", api.Handle(b.Release))
	mux.HandleFunc("POST /v1/statements", api.Handle(func(_ context.Context, st *sign.Statement) (*api.Ack, error) {
		return b.Publish(*st)
	}))
	mux.HandleFunc("GET /v1/log/consistency", func(w http.ResponseWriter, r *http.Request) {
		old, err1 := strconv.ParseInt(r.URL.Query().Get("old"), 10, 64)
		size, err2 := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
		if err1 != nil || err2 != nil {
			http.Error(w, "old and size must be integers", http.StatusBadRequest)
			return
		}
		api.Handle(func(context.Context, *struct{}) (*tlog.TreeProof, error) {
			p, err := b.ledger.Consistency(old, size)
			return &p, err
		})(w, r)
	})
	mux.Handle("GET /metrics", b.metrics.Handler())
	return mux
}
