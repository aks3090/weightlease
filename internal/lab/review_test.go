package lab

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/custodian"
	"github.com/aks3090/weightlease/internal/ledger"
)

// Updating firmware does not repair a guest that started on a vulnerable one.
func TestGuestLaunchedOnOldFirmwareIsDenied(t *testing.T) {
	w := world(t, Options{})
	h := *w.B
	h.LaunchTCB = oldTCB
	if err := w.stealFrom(&h); check.Of(err) != check.MinTCB {
		t.Fatalf("got %v, want %s denial", err, check.MinTCB)
	}
}

// stallingReader blocks reads while armed, like a host delaying storage.
type stallingReader struct {
	io.ReaderAt
	armed            bool
	entered, release chan struct{}
}

func newStall(b []byte) *stallingReader {
	return &stallingReader{ReaderAt: bytes.NewReader(b), entered: make(chan struct{}), release: make(chan struct{})}
}

func (s *stallingReader) ReadAt(p []byte, off int64) (int, error) {
	if s.armed {
		s.armed = false
		close(s.entered)
		<-s.release
	}
	return s.ReaderAt.ReadAt(p, off)
}

func TestStalledReadCannotOutliveItsLease(t *testing.T) {
	w := world(t, Options{})
	g, err := w.Keeper(w.A).Acquire(ctx, ModelID)
	if err != nil {
		t.Fatal(err)
	}
	s := newStall(w.Sealed)
	r, err := g.Open(s)
	if err != nil {
		t.Fatal(err)
	}
	s.armed = true
	buf := make([]byte, 64)
	done := make(chan error, 1)
	go func() { _, err := r.ReadAt(buf, 0); done <- err }()
	<-s.entered
	w.Advance(TTL)
	close(s.release)
	if err := <-done; check.Of(err) != check.LeaseExpiry {
		t.Errorf("stalled read returned %v, want %s denial", err, check.LeaseExpiry)
	}
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Error("plaintext was delivered after the lease ended")
	}
}

func TestStalledOpenDoesNotBlockRevocation(t *testing.T) {
	w := world(t, Options{})
	g, err := w.Keeper(w.A).Acquire(ctx, ModelID)
	if err != nil {
		t.Fatal(err)
	}
	s := newStall(w.Sealed)
	s.armed = true
	opened := make(chan struct{})
	go func() { g.Open(s); close(opened) }()
	<-s.entered
	ended := make(chan struct{})
	go func() { g.End(errors.New("revoked")); close(ended) }()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Error("a host stalling storage blocked the lease from ending")
	}
	close(s.release)
	<-ended
	<-opened
}

// The custodian must remember a checkpoint even if it refused the release that
// carried it. Otherwise a restart lets the platform present another history.
func TestCheckpointFromRejectedReleaseSurvivesRestart(t *testing.T) {
	w := world(t, Options{Dir: t.TempDir()})
	if err := w.stealFrom(w.A); err != nil {
		t.Fatal(err)
	}
	shared := w.BrokerLedger.Records()

	req, sk, err := w.insiderLease(func(l *api.Lease) { l.ChipID = w.A.ID() })
	if err != nil {
		t.Fatal(err)
	}
	if err := logTo(w.BrokerLedger, &req); err != nil {
		t.Fatal(err)
	}
	if err := w.insiderRedeem(req, sk); check.Of(err) != check.LeaseMatch {
		t.Fatalf("setup: got %v, want %s denial", err, check.LeaseMatch)
	}

	fork, err := ledger.Open("", w.LogSigner)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range shared {
		if _, err := fork.Write(r); err != nil {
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
	if req, sk, err = w.insiderLease(nil); err != nil {
		t.Fatal(err)
	}
	if err := logTo(fork, &req); err != nil {
		t.Fatal(err)
	}
	if err := w.insiderRedeem(req, sk); check.Of(err) != check.LogConsistency {
		t.Fatalf("got %v, want %s denial", err, check.LogConsistency)
	}
}
