// Package keeper runs inside the attested guest. It obtains both key shares,
// opens sealed models, and stops serving plaintext when its lease ends.
//
// Lease enforcement is only as trustworthy as the measured image that contains
// this package, which is why policy pins launch measurements.
package keeper

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/container"
	"github.com/aks3090/weightlease/internal/keys"
)

// Attester produces evidence bound to a session.
type Attester interface {
	Attest(attest.Session) (attest.Evidence, error)
}

type Keeper struct {
	Host              Attester
	Broker, Custodian *api.Client
	Now               func() time.Time
	Skip              check.Set
}

// NewSession fetches both challenges and creates a fresh hybrid KEM key.
func NewSession(ctx context.Context, broker, custodian *api.Client, modelID string) (attest.Session, hpke.PrivateKey, error) {
	var b, c api.Challenge
	if err := broker.Call(ctx, "/v1/challenge", nil, &b); err != nil {
		return attest.Session{}, nil, err
	}
	if err := custodian.Call(ctx, "/v1/challenge", nil, &c); err != nil {
		return attest.Session{}, nil, err
	}
	sk, err := keys.KEM().GenerateKey()
	if err != nil {
		return attest.Session{}, nil, err
	}
	return attest.Session{BrokerNonce: b.Nonce, CustodianNonce: c.Nonce, ModelID: modelID, KEMKey: sk.PublicKey().Bytes()}, sk, nil
}

// Redeem exchanges evidence for both shares and derives the KEK.
func Redeem(ctx context.Context, broker, custodian *api.Client, s attest.Session, sk hpke.PrivateKey, ev attest.Evidence) (*api.Lease, []byte, error) {
	req := api.ReleaseRequest{Session: s, Evidence: ev}
	var b api.ReleaseResponse
	if err := broker.Call(ctx, "/v1/release", req, &b); err != nil {
		return nil, nil, err
	}
	platform, err := keys.OpenShare(sk, keys.RolePlatform, b.Record, b.SealedShare)
	if err != nil {
		return nil, nil, err
	}
	lease, customer, err := RedeemCustody(ctx, custodian, sk, api.CustodyRequest{ReleaseRequest: req, Record: b.Record, Proof: b.Proof})
	if err != nil {
		return nil, nil, err
	}
	kek, err := keys.DeriveKEK(platform, customer, lease.ModelID, lease.KeyID)
	return lease, kek, err
}

// RedeemCustody obtains the customer's share for an already logged release.
func RedeemCustody(ctx context.Context, custodian *api.Client, sk hpke.PrivateKey, req api.CustodyRequest) (*api.Lease, []byte, error) {
	var c api.CustodyResponse
	if err := custodian.Call(ctx, "/v1/release", req, &c); err != nil {
		return nil, nil, err
	}
	share, err := keys.OpenShare(sk, keys.RoleCustomer, req.Record, c.SealedShare)
	if err != nil {
		return nil, nil, err
	}
	var rec api.Record
	if err := json.Unmarshal(req.Record, &rec); err != nil || rec.Lease == nil {
		return nil, nil, errors.New("malformed lease record")
	}
	return rec.Lease, share, nil
}

// Grant is a live lease.
type Grant struct {
	k       *Keeper
	modelID string

	mu       sync.RWMutex
	lease    *api.Lease
	kek      []byte
	deadline time.Time
	ended    error
}

func (k *Keeper) Acquire(ctx context.Context, modelID string) (*Grant, error) {
	g := &Grant{k: k, modelID: modelID}
	return g, g.Renew(ctx)
}

// Renew repeats the full attestation. The deadline runs from before the first
// request, so network delay and clock skew only ever shorten a lease.
func (g *Grant) Renew(ctx context.Context) error {
	k := g.k
	start := k.Now()
	s, sk, err := NewSession(ctx, k.Broker, k.Custodian, g.modelID)
	if err != nil {
		return err
	}
	ev, err := k.Host.Attest(s)
	if err != nil {
		return err
	}
	lease, kek, err := Redeem(ctx, k.Broker, k.Custodian, s, sk, ev)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended != nil {
		return g.ended
	}
	g.lease, g.kek = lease, kek
	g.deadline = start.Add(time.Duration(lease.TTLSeconds) * time.Second)
	return nil
}

func (g *Grant) Lease() *api.Lease {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.lease
}

func (g *Grant) alive() error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.ended != nil {
		return g.ended
	}
	if !g.k.Skip[check.LeaseExpiry] && !g.k.Now().Before(g.deadline) {
		return check.Deny(check.LeaseExpiry, "lease on %s has ended", g.modelID)
	}
	return nil
}

// End drops the lease. Go cannot guarantee that every copy of a key is erased,
// so this relies on guest memory encryption for anything left behind.
func (g *Grant) End(reason error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended == nil {
		g.ended = reason
	}
	clear(g.kek)
	g.kek = nil
}

// Open returns a plaintext view of a sealed model that works while the lease
// does. No lock is held during host-controlled I/O, so a host that stalls
// storage cannot stop the lease from ending.
func (g *Grant) Open(sealed io.ReaderAt) (*container.Reader, error) {
	if err := g.alive(); err != nil {
		return nil, err
	}
	g.mu.RLock()
	kek := bytes.Clone(g.kek)
	g.mu.RUnlock()
	defer clear(kek)
	r, err := container.Open(sealed, kek)
	if err != nil {
		return nil, err
	}
	r.Guard = g.alive
	return r, nil
}

// Keep renews at a third of the TTL until ctx is done or the lease is lost.
//
// An outage is tolerated until the current lease runs out. A denial ends the
// lease at once, except for the two that occur in healthy systems: policy that
// has reached only one service so far, and a challenge that aged out in flight.
func (g *Grant) Keep(ctx context.Context) error {
	wait := time.Duration(g.Lease().TTLSeconds) * time.Second / 3
	retry := max(wait/10, 50*time.Millisecond)
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		err := g.Renew(ctx)
		switch c := check.Of(err); {
		case err == nil:
			t.Reset(wait)
			continue
		case c != "" && c != check.LeaseMatch && c != check.Nonce:
			g.End(err)
			return err
		}
		if dead := g.alive(); dead != nil {
			g.End(dead)
			return errors.Join(dead, err)
		}
		t.Reset(retry)
	}
}
