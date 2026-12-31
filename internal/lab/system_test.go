package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/broker"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/custodian"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
)

func world(t *testing.T, o Options) *World {
	t.Helper()
	w, err := NewWorld(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	return w
}

func (w *World) revokeModel(t *testing.T) {
	t.Helper()
	if err := w.Publish(w.Owner, policy.KindRevocation, policy.Revocation{Kind: "model", Value: ModelID, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
}

func TestNeitherShareAloneOpensTheModel(t *testing.T) {
	w := world(t, Options{})
	p, _ := w.BrokerKeys.Share(ctx, KeyID)
	c, _ := w.CustodianKeys.Share(ctx, KeyID)
	zero := make([]byte, keys.ShareSize)
	for name, pair := range map[string][2][]byte{"platform": {p, zero}, "customer": {zero, c}, "swapped": {c, p}} {
		kek, err := keys.DeriveKEK(pair[0], pair[1], ModelID, KeyID)
		if err != nil {
			t.Fatal(err)
		}
		if w.decrypt(kek) == nil {
			t.Errorf("%s share opened the model", name)
		}
	}
}

func TestDenialsOutsideTheAttackMatrix(t *testing.T) {
	w := world(t, Options{})
	one := *w.A
	one.GPUs = w.A.GPUs[:1]
	if err := w.stealFrom(&one); check.Of(err) != check.GPUCount {
		t.Errorf("one GPU of two: %v", err)
	}
	twice := *w.A
	twice.GPUs = append(twice.GPUs[:1:1], twice.GPUs[0])
	if err := w.stealFrom(&twice); check.Of(err) != check.GPUCount {
		t.Errorf("same GPU twice: %v", err)
	}
	if _, err := w.Keeper(w.A).Acquire(ctx, "unknown-model"); check.Of(err) != check.NoPolicy {
		t.Errorf("unknown model: %v", err)
	}
	s, sk, err := w.session()
	if err != nil {
		t.Fatal(err)
	}
	w.Advance(2 * time.Minute)
	ev, err := w.A.Attest(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.steal(s, sk, ev); check.Of(err) != check.Nonce {
		t.Errorf("expired challenge: %v", err)
	}
	// A signature swapped in from another GPU must not authenticate claims.
	if s, sk, err = w.session(); err != nil {
		t.Fatal(err)
	}
	if ev, err = w.A.Attest(s); err != nil {
		t.Fatal(err)
	}
	ev.GPUs[0].Sig = ev.GPUs[1].Sig
	if ev, err = w.A.AttestWith(s, ev.GPUs); err != nil {
		t.Fatal(err)
	}
	if err := w.steal(s, sk, ev); check.Of(err) != check.GPUSig {
		t.Errorf("mismatched GPU signature: %v", err)
	}
}

func TestMisspelledPolicyFieldIsRejected(t *testing.T) {
	w := world(t, Options{})
	err := w.Publish(w.Owner, policy.KindPolicy, map[string]any{
		"model_id": ModelID, "version": 3, "key_id": KeyID, "measurements": []string{"aa"},
		"sites": []string{"us-west"}, "min_gpus": 1, "ttl_seconds": 60, "min_tbc": map[string]int{"snp": 20}})
	if err == nil {
		t.Fatal("policy with a misspelled min_tcb was accepted")
	}
	if err := w.stealFrom(w.A); err != nil {
		t.Fatalf("rejected policy changed state: %v", err)
	}
}

func TestReplayedStatementsDoNotGrowTheLog(t *testing.T) {
	w := world(t, Options{})
	st, err := w.Owner.Sign(policy.KindRevocation, policy.Revocation{Kind: "gpu", Value: "g", Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	before := len(w.BrokerLedger.Records())
	for range 5 {
		if err := w.Send(st); err != nil {
			t.Fatal(err)
		}
		if err := w.Publish(w.Owner, policy.KindPolicy, w.Policy); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(w.BrokerLedger.Records()) - before; got != 1 {
		t.Fatalf("ledger grew by %d records, want 1", got)
	}
}

// Publishing reaches one service before the other. A running workload must
// ride that out, while new leases wait for both to agree.
func TestHalfPublishedPolicyDoesNotKillRunningLeases(t *testing.T) {
	w := world(t, Options{TTL: 3 * time.Second})
	_, read, _ := keep(t, w)
	p := w.Policy
	p.Version++
	st, err := w.Owner.Sign(policy.KindPolicy, p)
	if err != nil {
		t.Fatal(err)
	}
	var ack api.Ack
	if err := w.Custodian.Call(ctx, "/v1/statements", st, &ack); err != nil {
		t.Fatal(err)
	}
	if err := w.stealFrom(w.B); check.Of(err) != check.LeaseMatch {
		t.Fatalf("new lease with split policy: %v", err)
	}
	time.Sleep(1500 * time.Millisecond) // past the first renewal attempt
	if err := w.Send(st); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second) // past the original deadline
	if err := read(); err != nil {
		t.Fatalf("lease did not survive the rollout: %v", err)
	}
}

// Releases race a revocation. Whatever the interleaving, the log must never
// show a lease after the revocation that forbids it.
func TestNoLeaseIsLoggedAfterRevocation(t *testing.T) {
	w := world(t, Options{Dir: t.TempDir()})
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var released, denied atomic.Int64
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				switch err := w.stealFrom(w.A); {
				case err == nil:
					released.Add(1)
				case check.Of(err) == check.Revoked:
					denied.Add(1)
					return
				default:
					t.Error(err)
					return
				}
			}
		})
	}
	for released.Load() < 20 && !t.Failed() {
		time.Sleep(time.Millisecond)
	}
	w.revokeModel(t)
	wg.Wait()
	close(stop)

	revoked := false
	for i, raw := range w.BrokerLedger.Records() {
		var r api.Record
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if r.Statement != nil && r.Statement.Kind == policy.KindRevocation {
			revoked = true
		} else if r.Lease != nil && revoked {
			t.Fatalf("record %d leases the model after its revocation", i)
		}
	}
	if !revoked || denied.Load() == 0 {
		t.Fatalf("race was not exercised: revoked=%v denied=%d", revoked, denied.Load())
	}
}

func TestRestartRemembersRevocationAndPolicyVersion(t *testing.T) {
	w := world(t, Options{Dir: t.TempDir()})
	w.revokeModel(t)

	b, err := broker.New(w.verifier(), w.state(), w.BrokerLedger, w.BrokerKeys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Publish(w.FirstPolicy); check.Of(err) != check.PolicyRollback {
		t.Errorf("restarted broker, old policy: %v", err)
	}
	srv := httptest.NewServer(b.Handler())
	defer srv.Close()
	k := w.Keeper(w.A)
	k.Broker = api.NewClient(srv.URL)
	if _, err := k.Acquire(ctx, ModelID); check.Of(err) != check.Revoked {
		t.Errorf("restarted broker, revoked model: %v", err)
	}
}

func TestRestartedCustodianStillDetectsAFork(t *testing.T) {
	w := world(t, Options{Dir: t.TempDir()})
	if err := w.stealFrom(w.A); err != nil {
		t.Fatal(err)
	}
	fork, err := ledger.Open("", w.LogSigner)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if _, err := fork.Write([]byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	src := func(_ context.Context, old, size int64) (tlog.TreeProof, error) { return fork.Consistency(old, size) }
	w.log.Store(&src)
	c, err := custodian.New(custodian.Config{Verifier: w.verifier(), State: w.state(), Journal: w.Journal,
		Store: w.CustodianKeys, LogKey: w.LogKey, Log: &w.log})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(c.Handler())
	defer srv.Close()
	w.Custodian = api.NewClient(srv.URL)
	req, sk, err := w.insiderLease(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := logTo(fork, &req); err != nil {
		t.Fatal(err)
	}
	if err := w.insiderRedeem(req, sk); check.Of(err) != check.LogConsistency {
		t.Fatalf("got %v", err)
	}
}

// outage fails requests while down is set.
type outage struct {
	down atomic.Bool
	next http.RoundTripper
}

func (o *outage) RoundTrip(r *http.Request) (*http.Response, error) {
	if o.down.Load() {
		return nil, context.DeadlineExceeded
	}
	return o.next.RoundTrip(r)
}

func keep(t *testing.T, w *World) (*outage, func() error, <-chan error) {
	t.Helper()
	o := &outage{next: w.Broker.HTTP.Transport}
	w.Broker.HTTP.Transport = o
	g, err := w.Keeper(w.A).Acquire(ctx, ModelID)
	if err != nil {
		t.Fatal(err)
	}
	r, err := g.Open(bytes.NewReader(w.Sealed))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	c, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() { done <- g.Keep(c) }()
	return o, func() error { _, err := r.ReadAt(make([]byte, 8), 0); return err }, done
}

func TestShortOutageIsInvisibleAndLongOutageFailsClosed(t *testing.T) {
	w := world(t, Options{TTL: 3 * time.Second})
	o, read, done := keep(t, w)

	o.down.Store(true)
	time.Sleep(1500 * time.Millisecond) // past the first renewal attempt
	if err := read(); err != nil {
		t.Fatalf("read during a short outage: %v", err)
	}
	o.down.Store(false)
	time.Sleep(2 * time.Second) // past the original deadline
	if err := read(); err != nil {
		t.Fatalf("read after recovery: %v", err)
	}

	o.down.Store(true)
	select {
	case err := <-done:
		if check.Of(err) != check.LeaseExpiry {
			t.Fatalf("keeper stopped with %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("keeper outlived its lease")
	}
	if check.Of(read()) != check.LeaseExpiry {
		t.Fatal("plaintext readable after the lease ended")
	}
}

func TestRevocationEndsLeaseAtNextRenewal(t *testing.T) {
	w := world(t, Options{TTL: 3 * time.Second})
	_, read, done := keep(t, w)
	w.revokeModel(t)
	select {
	case err := <-done:
		if check.Of(err) != check.Revoked {
			t.Fatalf("keeper stopped with %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("keeper did not notice the revocation by its first renewal")
	}
	if read() == nil {
		t.Fatal("plaintext readable after a denied renewal")
	}
}
