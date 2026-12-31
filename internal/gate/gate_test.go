package gate

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
)

// A retry can arrive after the original is applied but before it is durable.
// Acknowledging it then would let a crash erase an acknowledged revocation.
func TestDuplicateIsNotAcknowledgedUntilDurable(t *testing.T) {
	k, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(filepath.Join(t.TempDir(), "log"), nil)
	if err != nil {
		t.Fatal(err)
	}
	g := New(&attest.Verifier{Now: time.Now}, &policy.State{Owner: k.Public(), Platform: k.Public()})
	st, err := k.Sign(policy.KindRevocation, policy.Revocation{Kind: "model", Value: "m", Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(api.Record{Statement: &st})
	if err != nil {
		t.Fatal(err)
	}
	// The original publication, stopped between its write and its fsync.
	if err := g.State.Apply(st); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(raw); err != nil {
		t.Fatal(err)
	}
	l.Close() // the fsync can now only fail
	if ack, err := g.Publish(l, st); err == nil {
		t.Fatalf("acknowledged a revocation that is not durable: %+v", ack)
	}
}
