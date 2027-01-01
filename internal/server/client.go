package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/keeper"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
	"github.com/aks3090/weightlease/internal/sim"
)

// GuestOptions configures a simulated confidential guest.
type GuestOptions struct {
	Dir       string // the guest directory written by Init
	Broker    string
	Custodian string
	Hold      bool          // keep renewing the lease until it is lost
	Wait      time.Duration // how long to retry services that cannot be reached
}

// acquire retries outages, which are normal while a deployment starts. A denial
// is a decision, so it is returned at once.
func acquire(ctx context.Context, k *keeper.Keeper, wait time.Duration) (*keeper.Grant, error) {
	deadline := time.Now().Add(wait)
	for {
		g, err := k.Acquire(ctx, demoModel)
		if err == nil {
			return g, nil
		}
		if check.Of(err) != "" || !time.Now().Before(deadline) {
			return nil, err
		}
		slog.Warn("services unavailable, retrying", "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Guest attests, obtains a lease, decrypts the model and checks it against the
// digest recorded when it was sealed.
func Guest(ctx context.Context, o GuestOptions) error {
	b, err := os.ReadFile(filepath.Join(o.Dir, "host.json"))
	if err != nil {
		return err
	}
	host, err := sim.ParseHost(b)
	if err != nil {
		return err
	}
	sealed, err := os.Open(filepath.Join(o.Dir, "model.sealed"))
	if err != nil {
		return err
	}
	defer sealed.Close()
	want, err := os.ReadFile(filepath.Join(o.Dir, "model.sha256"))
	if err != nil {
		return err
	}

	k := &keeper.Keeper{Host: host, Broker: api.NewClient(o.Broker), Custodian: api.NewClient(o.Custodian), Now: time.Now}
	g, err := acquire(ctx, k, o.Wait)
	if err != nil {
		return err
	}
	l := g.Lease()
	slog.Info("lease acquired", "lease", l.ID, "policy_version", l.PolicyVersion, "ttl_seconds", l.TTLSeconds)
	r, err := g.Open(sealed)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(r, 0, r.Header.PlainSize))
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != string(bytes.TrimSpace(want)) {
		return errors.New("decrypted model does not match its recorded digest")
	}
	slog.Info("model decrypted and verified", "bytes", n)
	if !o.Hold {
		return nil
	}
	err = g.Keep(ctx)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// Send publishes one signed statement to each service in order. Repeating a
// statement is harmless, so a partial failure is fixed by running it again.
func Send(ctx context.Context, st sign.Statement, urls ...string) error {
	for _, u := range urls {
		var ack api.Ack
		if err := api.NewClient(u).Call(ctx, "/v1/statements", st, &ack); err != nil {
			return fmt.Errorf("%s: %w", u, err)
		}
		slog.Info("statement accepted", "service", u, "kind", st.Kind, "index", ack.Index, "duplicate", ack.Duplicate)
	}
	return nil
}

// ReadStatement loads a signed statement from a file.
func ReadStatement(path string) (st sign.Statement, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	return st, sign.Decode(b, &st)
}

// Revoke signs a revocation with the key in keyFile.
func Revoke(keyFile string, r policy.Revocation) (sign.Statement, error) {
	b, err := os.ReadFile(keyFile)
	if err != nil {
		return sign.Statement{}, err
	}
	k, err := sign.ParseKey(b)
	if err != nil {
		return sign.Statement{}, fmt.Errorf("%s: %w", keyFile, err)
	}
	return k.Sign(policy.KindRevocation, r)
}
