// Package gate is the admission path that the broker and the custodian each
// run independently: challenge, evidence verification and policy state.
package gate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
)

const (
	nonceTTL  = time.Minute
	nonceBody = 16 + 8
)

type Gate struct {
	// Mu orders policy changes against release decisions.
	Mu    sync.Mutex
	State *policy.State

	verifier *attest.Verifier
	macKey   []byte

	usedMu sync.Mutex
	used   map[string]time.Time
	swept  time.Time
}

func New(v *attest.Verifier, s *policy.State) *Gate {
	g := &Gate{State: s, verifier: v, macKey: make([]byte, 32), used: map[string]time.Time{}}
	rand.Read(g.macKey)
	return g
}

// Challenge returns a self-authenticating nonce. Issuing one stores nothing,
// so unauthenticated callers cannot exhaust memory. The MAC key is per-process,
// which also voids every outstanding challenge on restart.
func (g *Gate) Challenge() []byte {
	n := make([]byte, 16, nonceBody+sha256.Size)
	rand.Read(n)
	n = binary.BigEndian.AppendUint64(n, uint64(g.verifier.Now().Add(nonceTTL).UnixNano()))
	return append(n, g.mac(n)...)
}

func (g *Gate) mac(b []byte) []byte {
	m := hmac.New(sha256.New, g.macKey)
	m.Write(b)
	return m.Sum(nil)
}

func (g *Gate) nonceExpiry(n []byte) (time.Time, error) {
	if len(n) != nonceBody+sha256.Size || !hmac.Equal(n[nonceBody:], g.mac(n[:nonceBody])) {
		return time.Time{}, check.Deny(check.Nonce, "challenge was not issued by this service")
	}
	exp := time.Unix(0, int64(binary.BigEndian.Uint64(n[16:nonceBody])))
	if !g.verifier.Now().Before(exp) {
		return time.Time{}, check.Deny(check.Nonce, "challenge has expired")
	}
	return exp, nil
}

func (g *Gate) consume(n []byte, exp time.Time) error {
	g.usedMu.Lock()
	defer g.usedMu.Unlock()
	now := g.verifier.Now()
	if now.Sub(g.swept) > nonceTTL {
		for k, e := range g.used {
			if !now.Before(e) {
				delete(g.used, k)
			}
		}
		g.swept = now
	}
	if _, dup := g.used[string(n)]; dup {
		return check.Deny(check.Nonce, "challenge was already used")
	}
	g.used[string(n)] = exp
	return nil
}

// Publish applies a signed statement and journals it to l. Repeating one that
// is already in force succeeds without a new record, so publishers can retry
// safely and replayed statements cannot grow the log.
func (g *Gate) Publish(l *ledger.Ledger, st sign.Statement) (*api.Ack, error) {
	raw, err := json.Marshal(api.Record{Statement: &st})
	if err != nil {
		return nil, err
	}
	idx, err := func() (int64, error) {
		g.Mu.Lock()
		defer g.Mu.Unlock()
		if err := g.State.Apply(st); err != nil {
			return 0, err
		}
		return l.Write(raw)
	}()
	if errors.Is(err, policy.ErrInForce) {
		// The original may still be waiting for its fsync.
		return &api.Ack{Duplicate: true}, l.SyncAll()
	}
	if err != nil {
		return nil, err
	}
	return &api.Ack{Index: idx}, l.Sync(idx)
}

// Admit authenticates evidence against nonce, the challenge this service
// issued. The cheap MAC check runs first and the nonce is spent only once the
// signatures hold, so garbage costs little and stores nothing.
func (g *Gate) Admit(ev attest.Evidence, s attest.Session, nonce []byte) (*attest.Claims, error) {
	skip := g.verifier.Skip[check.Nonce]
	exp, err := g.nonceExpiry(nonce)
	if err != nil && !skip {
		return nil, err
	}
	if _, err := keys.KEM().NewPublicKey(s.KEMKey); err != nil {
		return nil, check.Deny(check.SessionBinding, "invalid session key")
	}
	c, err := g.verifier.Verify(ev, s)
	if err != nil {
		return nil, err
	}
	if !skip {
		if err := g.consume(nonce, exp); err != nil {
			return nil, err
		}
	}
	return c, nil
}
