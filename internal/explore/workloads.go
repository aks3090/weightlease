package explore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/container"
	"github.com/aks3090/weightlease/internal/keeper"
	"github.com/aks3090/weightlease/internal/ledger"
)

// event is something that can happen at any point.
type event struct {
	name       string
	applies    func(point) bool
	concurrent func(*run) // runs beside the paused workload
	then       func(*run) // runs after that, before the workload resumes
}

func atSync(p point) bool { return strings.HasSuffix(p.name, "ledger sync") }

func crashes(m crashMode, names ...string) func(*run) {
	return func(r *run) { r.crash(m, names...) }
}

func revoke(r *run) { r.publish(r.revocation) }

var events = []*event{
	{name: "revoke", concurrent: revoke},
	{name: "revoke, then crash", concurrent: revoke, then: crashes(loseUnsynced, brokerNode, custodianNode)},
	{name: "lease expires", then: func(r *run) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.offset += ttl
	}},
	{name: "guest ends lease", concurrent: func(r *run) {
		r.mu.Lock()
		g := r.grant
		r.mu.Unlock()
		if g == nil {
			return
		}
		g.End(errors.New("ended"))
		r.mu.Lock()
		defer r.mu.Unlock()
		r.ended = true
	}},
	{name: "sync fails", applies: atSync, then: func(r *run) {
		for _, n := range r.nodes {
			n.disk.failNextSync()
		}
	}},
	{name: "broker crash, " + string(loseUnsynced), then: crashes(loseUnsynced, brokerNode)},
	{name: "broker crash, " + string(tornWrite), then: crashes(tornWrite, brokerNode)},
	{name: "broker crash, " + string(keepUnsynced), then: crashes(keepUnsynced, brokerNode)},
	{name: "custodian crash, " + string(loseUnsynced), then: crashes(loseUnsynced, custodianNode)},
	{name: "custodian crash, " + string(tornWrite), then: crashes(tornWrite, custodianNode)},
	{name: "custodian crash, " + string(keepUnsynced), then: crashes(keepUnsynced, custodianNode)},
}

type workload struct {
	name  string
	reads bool // must decrypt something when undisturbed
	run   func(*run)
}

var workloads = []workload{
	{"lifecycle", true, lifecycle},
	{"forked log", false, forkedLog},
}

func (r *run) keeper() *keeper.Keeper {
	return &keeper.Keeper{Host: r.host, Broker: r.client(brokerNode), Custodian: r.client(custodianNode), Now: r.now}
}

// acquire retries outages but not denials.
func (r *run) acquire() *keeper.Grant {
	for range 3 {
		g, err := r.keeper().Acquire(context.Background(), modelID)
		if err == nil {
			return g
		}
		if check.Of(err) != "" {
			break
		}
	}
	return nil
}

// read decrypts from two chunks and checks that plaintext was still allowed.
func (r *run) read(g *keeper.Grant, rd *container.Reader) {
	for _, off := range []int64{0, 9000} {
		_, err := rd.ReadAt(make([]byte, 16), off)
		now := r.now()
		r.mu.Lock()
		ended := r.ended
		if err == nil {
			r.reads++
		}
		r.mu.Unlock()
		if err != nil {
			continue
		}
		if !now.Before(g.Lease().IssuedAt.Add(ttl)) {
			r.violate("plaintext returned after the lease expired")
		}
		if ended {
			r.violate("plaintext returned after the lease was ended")
		}
	}
}

// lifecycle is the normal life of a model: publish, lease, read, revoke, renew.
func lifecycle(r *run) {
	r.publish(r.inventory)
	r.publish(r.policySt)
	g := r.acquire()
	var rd *container.Reader
	if g != nil {
		r.mu.Lock()
		r.grant = g
		r.mu.Unlock()
		var err error
		if rd, err = g.Open(hookedStorage{r, bytes.NewReader(r.sealed)}); err == nil {
			r.read(g, rd)
		}
	}
	r.publish(r.revocation)
	if g != nil {
		if rd != nil {
			r.read(g, rd)
		}
		revoked := r.isAcked(brokerNode, custodianNode)
		if g.Renew(context.Background()) == nil && revoked {
			r.violate("lease renewed after an acknowledged revocation")
		}
		if rd != nil {
			r.read(g, rd)
		}
	}
	revoked := r.isAcked(brokerNode, custodianNode)
	if r.acquire() != nil && revoked {
		r.violate("new lease granted after an acknowledged revocation")
	}
}

// forkedLog is a malicious platform that shows the custodian two histories. It
// first presents a release the custodian refuses, then, on a branch without
// that release, one the custodian would otherwise allow.
func forkedLog(r *run) {
	r.publish(r.inventory)
	r.publish(r.policySt)
	if r.acquire() == nil {
		return
	}
	data, _ := r.nodes[brokerNode].disk.snapshot()
	shared := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))

	first := r.present(shared, false, func(l *api.Lease) { l.ChipID = "another machine" })
	second := r.present(shared, true, nil)
	if check.Of(first) == check.LeaseMatch && second == nil {
		r.violate("custodian accepted a log that contradicts one it had already answered for")
	}
}

// present logs a lease on its own branch of the platform's log and asks the
// custodian to honor it, retrying outages with fresh evidence.
func (r *run) present(shared [][]byte, filler bool, edit func(*api.Lease)) error {
	branch, err := ledger.Open("", r.logSigner)
	if err != nil {
		return err
	}
	records := shared
	if filler {
		records = append(records[:len(records):len(records)], []byte(`{}`))
	}
	for _, rec := range records {
		if _, err := branch.Write(rec); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.branch = branch
	r.mu.Unlock()

	ctx, custodian := context.Background(), r.client(custodianNode)
	for range 3 {
		if err = r.presentOnce(ctx, custodian, branch, edit); err == nil || check.Of(err) != "" {
			return err
		}
	}
	return err
}

func (r *run) presentOnce(ctx context.Context, custodian *api.Client, branch *ledger.Ledger, edit func(*api.Lease)) error {
	s, _, err := keeper.NewSession(ctx, r.client(brokerNode), custodian, modelID)
	if err != nil {
		return err
	}
	ev, err := r.host.Attest(s)
	if err != nil {
		return err
	}
	claims, err := r.verifier(r.now).Verify(ev, s)
	if err != nil {
		return err
	}
	lease := api.NewLease(&r.model, claims, r.now())
	if edit != nil {
		edit(lease)
	}
	record, err := json.Marshal(api.Record{Lease: lease})
	if err != nil {
		return err
	}
	idx, err := branch.Write(record)
	if err != nil {
		return err
	}
	if err := branch.Sync(idx); err != nil {
		return err
	}
	cp, head, err := branch.Checkpoint()
	if err != nil {
		return err
	}
	proof, err := branch.Inclusion(idx, head.Size)
	if err != nil {
		return err
	}
	return custodian.Call(ctx, "/v1/release", api.CustodyRequest{
		ReleaseRequest: api.ReleaseRequest{Session: s, Evidence: ev}, Record: record,
		Proof: api.LogProof{Index: idx, Checkpoint: cp, Hashes: proof}}, &api.CustodyResponse{})
}
