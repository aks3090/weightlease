// Package explore checks WeightLease's guarantees under faults at every step.
//
// The attack lab asks whether each check is necessary. It cannot see bugs in
// the time between a check and its effect. This package runs a workload once to
// number every point where a process touches a disk, the network, a key store or
// guest storage. It then repeats the workload for each point and each event,
// injecting a crash, revocation, lease expiry or I/O failure exactly there, and
// checks guarantees that must hold whatever happened.
//
// Everything runs in one process against simulated disks and an in-memory
// network, so "crash" discards exactly what a real crash could lose.
package explore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-sev-guest/kds"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/broker"
	"github.com/aks3090/weightlease/internal/container"
	"github.com/aks3090/weightlease/internal/custodian"
	"github.com/aks3090/weightlease/internal/keeper"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
	"github.com/aks3090/weightlease/internal/sim"
)

const (
	brokerNode    = "broker"
	custodianNode = "custodian"

	modelID = "m"
	keyID   = "k1"
	ttl     = 5 * time.Minute

	// How long an event may take to finish while the workload is paused.
	// Inside a service, waiting for the service's own lock is legitimate, so
	// the event is then left to finish later. While something outside our
	// control is stalled, nothing may wait for it.
	internalWait = 50 * time.Millisecond
	externalWait = 10 * time.Second
)

// fixture is everything the runs share and never modify.
type fixture struct {
	fleet                *sim.Fleet
	host                 *sim.Host
	owner, platform      *sign.Key
	logSigner, jrnSigner note.Signer
	logKey               note.Verifier
	model                policy.Model
	inventory, policySt  sign.Statement
	revocation           sign.Statement
	platformKeys         *keys.MemStore
	customerKeys         *keys.MemStore
	sealed               []byte
	epoch                time.Time
}

func newLogKey(name string) (note.Signer, note.Verifier, error) {
	sk, vk, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return nil, nil, err
	}
	s, err := note.NewSigner(sk)
	if err != nil {
		return nil, nil, err
	}
	v, err := note.NewVerifier(vk)
	return s, v, err
}

func newFixture() (*fixture, error) {
	f := &fixture{epoch: time.Now(), platformKeys: &keys.MemStore{}, customerKeys: &keys.MemStore{}}
	image := sha512.Sum384([]byte("explore"))
	var err error
	if f.fleet, err = sim.NewFleet(f.epoch); err != nil {
		return nil, err
	}
	if f.host, err = f.fleet.NewHost(image, kds.TCBParts{BlSpl: 4, SnpSpl: 22, UcodeSpl: 213}, 1); err != nil {
		return nil, err
	}
	if f.owner, err = sign.Generate(); err != nil {
		return nil, err
	}
	if f.platform, err = sign.Generate(); err != nil {
		return nil, err
	}
	if f.logSigner, f.logKey, err = newLogKey("log"); err != nil {
		return nil, err
	}
	if f.jrnSigner, _, err = newLogKey("journal"); err != nil {
		return nil, err
	}

	f.model = policy.Model{ModelID: modelID, Version: 1, KeyID: keyID, Measurements: []string{hex.EncodeToString(image[:])},
		Sites: []string{"s"}, MinGPUs: 1, TTLSeconds: int(ttl / time.Second)}
	if f.inventory, err = f.platform.Sign(policy.KindInventory, policy.Inventory{Version: 1,
		Hosts: []policy.Host{{ChipID: f.host.ID(), Site: "s", GPUs: f.host.GPUIDs()}}}); err != nil {
		return nil, err
	}
	if f.policySt, err = f.owner.Sign(policy.KindPolicy, f.model); err != nil {
		return nil, err
	}
	if f.revocation, err = f.owner.Sign(policy.KindRevocation, policy.Revocation{Kind: "model", Value: modelID, Reason: "r"}); err != nil {
		return nil, err
	}

	p, err := f.platformKeys.Create(keyID)
	if err != nil {
		return nil, err
	}
	c, err := f.customerKeys.Create(keyID)
	if err != nil {
		return nil, err
	}
	kek, err := keys.DeriveKEK(p, c, modelID, keyID)
	if err != nil {
		return nil, err
	}
	plain := bytes.Repeat([]byte("weights!"), 2048)
	var out container.Buffer
	err = container.Seal(&out, bytes.NewReader(plain), int64(len(plain)), modelID, keyID, kek, 4<<10, 1)
	f.sealed = out.B
	return f, err
}

func (f *fixture) verifier(now func() time.Time) *attest.Verifier {
	return &attest.Verifier{AMDRoots: f.fleet.AMDRoots(), GPURoots: f.fleet.GPURoots(), Now: now}
}

// point is one place where an event can be injected.
type point struct {
	name     string
	external bool // the platform, host or network controls how long this takes
}

// injection places an event at a numbered point.
type injection struct {
	event *event
	index int
}

// run is one execution of a workload with its injected events, in order.
type run struct {
	*fixture
	inject []injection

	mu         sync.Mutex
	points     []point
	fired      int
	busy       bool // an event is in progress, so points are not counted
	pending    []chan struct{}
	offset     time.Duration
	nodes      map[string]*node
	acked      map[string]bool // services that acknowledged the revocation
	grant      *keeper.Grant
	ended      bool // End returned
	branch     *ledger.Ledger
	releases   int
	reads      int
	violations []string
}

// node is one service with its disk. Crashing it swaps in a new process.
type node struct {
	disk    *disk
	gen     int
	handler http.Handler // nil while down
	state   *policy.State
}

func (r *run) violate(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if msg := fmt.Sprintf(format, args...); !slices.Contains(r.violations, msg) {
		r.violations = append(r.violations, msg)
	}
}

func (r *run) now() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.epoch.Add(r.offset)
}

// at marks an injection point. Only the workload's own goroutine reaches one
// before an event has fired, so numbering up to the first event is
// deterministic. After that it can vary with scheduling, which affects what is
// explored but not whether a violation is real.
func (r *run) at(name string, external bool) {
	r.mu.Lock()
	if r.busy {
		r.mu.Unlock()
		return
	}
	i := len(r.points)
	r.points = append(r.points, point{name, external})
	if r.fired == len(r.inject) || i != r.inject[r.fired].index {
		r.mu.Unlock()
		return
	}
	e := r.inject[r.fired].event
	r.fired++
	r.busy = true
	done := make(chan struct{})
	r.pending = append(r.pending, done)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		select {
		case <-done:
			r.busy = false
		default: // still running: the goroutine clears busy when it finishes
		}
	}()

	if e.concurrent == nil {
		close(done)
	} else {
		go func() {
			e.concurrent(r)
			r.mu.Lock()
			defer r.mu.Unlock()
			r.busy = false
			close(done)
		}()
		wait := internalWait
		if external {
			wait = externalWait
		}
		select {
		case <-done:
		case <-time.After(wait):
			if external {
				r.violate("%s could not complete while %q was stalled", e.name, name)
			}
		}
	}
	if e.then != nil {
		e.then(r)
	}
}

func (r *run) start(name string) error {
	n := r.nodes[name]
	v := r.verifier(r.now)
	state := &policy.State{Owner: r.owner.Public(), Platform: r.platform.Public()}
	signer, store := r.logSigner, r.platformKeys
	if name == custodianNode {
		signer, store = r.jrnSigner, r.customerKeys
	}
	l, err := ledger.OpenFile(n.disk.open(), signer)
	if err != nil {
		return err
	}
	hooked := hookedStore{r, name, store}
	var h http.Handler
	if name == brokerNode {
		b, err := broker.New(v, state, l, hooked)
		if err != nil {
			return err
		}
		h = b.Handler()
	} else {
		c, err := custodian.New(custodian.Config{Verifier: v, State: state, Journal: l, Store: hooked, LogKey: r.logKey, Log: platformLog{r}})
		if err != nil {
			return err
		}
		h = c.Handler()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n.handler, n.state = h, state
	return nil
}

// crash replaces a process. Code of the old one that is still running can no
// longer reach its disk, and anything it answers is dropped.
func (r *run) crash(m crashMode, names ...string) {
	for _, name := range names {
		n := r.nodes[name]
		r.mu.Lock()
		n.handler = nil
		n.gen++
		r.mu.Unlock()
		n.disk.crash(m)
		if err := r.start(name); err != nil {
			r.violate("%s cannot restart: %v", name, err)
		}
	}
}

type hookedStore struct {
	r    *run
	name string
	keys.Store
}

func (s hookedStore) Share(ctx context.Context, id string) ([]byte, error) {
	s.r.at(s.name+" key store", true)
	return s.Store.Share(ctx, id)
}

type hookedStorage struct {
	r *run
	io.ReaderAt
}

func (s hookedStorage) ReadAt(p []byte, off int64) (int, error) {
	s.r.at("guest storage read", true)
	return s.ReaderAt.ReadAt(p, off)
}

// platformLog is the log the custodian sees. A malicious platform may point it
// at a branch of its choosing.
type platformLog struct{ r *run }

func (p platformLog) Consistency(ctx context.Context, old, size int64) (tlog.TreeProof, error) {
	p.r.mu.Lock()
	branch := p.r.branch
	p.r.mu.Unlock()
	if branch != nil {
		p.r.at("log consistency request", true)
		return branch.Consistency(old, size)
	}
	return p.r.client(brokerNode).Consistency(ctx, old, size)
}

func (r *run) client(name string) *api.Client {
	return &api.Client{Base: "http://" + name, HTTP: &http.Client{Transport: r}}
}

// RoundTrip delivers a request to a node in memory.
func (r *run) RoundTrip(req *http.Request) (*http.Response, error) {
	name, path := req.URL.Host, req.URL.Path
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	r.at("request to "+name+path, true)
	r.mu.Lock()
	n := r.nodes[name]
	h, gen := n.handler, n.gen
	r.mu.Unlock()
	if h == nil {
		return nil, errors.New("connection refused")
	}
	in := httptest.NewRequest(req.Method, req.URL.RequestURI(), bytes.NewReader(body)).WithContext(req.Context())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, in)
	r.at("response from "+name+path, true)

	r.mu.Lock()
	dead := n.gen != gen
	r.mu.Unlock()
	if dead {
		return nil, errors.New("connection reset")
	}
	if rec.Code == http.StatusOK {
		r.observe(name, path, body, rec.Body.Bytes())
	}
	return rec.Result(), nil
}

// observe checks what a successful answer promises at the moment it is given.
func (r *run) observe(name, path string, req, resp []byte) {
	_, durable := r.nodes[name].disk.snapshot()
	switch {
	case path == "/v1/statements":
		var st sign.Statement
		if err := json.Unmarshal(req, &st); err != nil {
			r.violate("unreadable statement: %v", err)
			return
		}
		sig, _ := json.Marshal(st.EdSig)
		if !bytes.Contains(durable, sig) {
			r.violate("%s acknowledged a %s that is not durable", name, st.Kind)
		}
		if st.Kind == policy.KindRevocation {
			r.mu.Lock()
			r.acked[name] = true
			r.mu.Unlock()
		}
	case path == "/v1/release" && name == brokerNode:
		var out api.ReleaseResponse
		if err := json.Unmarshal(resp, &out); err != nil || !bytes.Contains(durable, out.Record) {
			r.violate("broker released a share without a durable record")
		}
	case path == "/v1/release":
		var in api.CustodyRequest
		var rec api.Record
		if json.Unmarshal(req, &in) != nil || json.Unmarshal(in.Record, &rec) != nil || rec.Lease == nil ||
			!bytes.Contains(durable, []byte(`"lease_id":"`+rec.Lease.ID+`"`)) {
			r.violate("custodian released a share without a durable record")
		}
		r.mu.Lock()
		r.releases++
		r.mu.Unlock()
	}
}

// publish retries until each service acknowledges, as an operator would.
func (r *run) publish(st sign.Statement) {
	for _, name := range []string{custodianNode, brokerNode} {
		for range 3 {
			var ack api.Ack
			if r.client(name).Call(context.Background(), "/v1/statements", st, &ack) == nil {
				break
			}
		}
	}
}

func (r *run) isAcked(names ...string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range names {
		if r.acked[n] {
			return true
		}
	}
	return false
}

// finish checks the guarantees that concern the whole history.
func (r *run) finish() {
	r.mu.Lock()
	pending := r.pending
	r.busy = true // checking is not part of the workload
	r.mu.Unlock()
	for i, done := range pending {
		select {
		case <-done:
		case <-time.After(externalWait):
			r.violate("%s never completed", r.inject[i].event.name)
			return
		}
	}
	r.mu.Lock()
	r.busy = true
	r.mu.Unlock()
	for name, n := range r.nodes {
		data, _ := n.disk.snapshot()
		revoked := false
		for line := range strings.Lines(string(data)) {
			var rec api.Record
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue // an unreadable log is reported by the restart below
			}
			if rec.Statement != nil && rec.Statement.Kind == policy.KindRevocation {
				revoked = true
			} else if revoked && (rec.Lease != nil || rec.Custody != nil) {
				r.violate("%s logged a release after the revocation that forbids it", name)
			}
		}
	}
	r.crash(loseUnsynced, brokerNode, custodianNode)
	for name, n := range r.nodes {
		if n.state == nil || !r.isAcked(name) {
			continue
		}
		// Asking for a release would not do: without a policy it is denied for
		// that reason first. Re-applying the revocation asks exactly this.
		if err := n.state.Apply(r.revocation); !errors.Is(err, policy.ErrInForce) {
			r.violate("%s forgot an acknowledged revocation", name)
		}
	}
}

// Violation is a guarantee that failed, and how to reproduce it.
type Violation struct {
	Workload, Event, Point string
	Index                  int
	Message                string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s: %s at point %d (%s): %s", v.Workload, v.Event, v.Index, v.Point, v.Message)
}

type Report struct {
	Points     map[string]int // injection points per workload
	Runs       int
	Violations []Violation
}

func (f *fixture) execute(w workload, inject ...injection) *run {
	r := &run{fixture: f, inject: inject, acked: map[string]bool{}, nodes: map[string]*node{}}
	for _, name := range []string{brokerNode, custodianNode} {
		r.nodes[name] = &node{disk: &disk{
			beforeWrite: func() { r.at(name+" ledger write", false) },
			beforeSync:  func() { r.at(name+" ledger sync", false) },
		}}
		if err := r.start(name); err != nil {
			r.violate("%s cannot start: %v", name, err)
			return r
		}
	}
	w.run(r)
	r.finish()
	return r
}

// Options selects how much to explore beyond every single event.
type Options struct {
	Pairs int    // random pairs of events to try as well
	Seed  uint64 // chooses the pairs
}

// Explore runs every workload with every event at every point, and then with
// randomly chosen pairs of events.
func Explore(o Options) (*Report, error) {
	f, err := newFixture()
	if err != nil {
		return nil, err
	}
	type job struct {
		w      workload
		inject []injection
		point  string
	}
	rep := &Report{Points: map[string]int{}}
	var jobs []job
	for _, w := range workloads {
		base := f.execute(w)
		if len(base.violations) > 0 {
			rep.Violations = append(rep.Violations, Violation{Workload: w.name, Event: "no event", Index: -1, Message: base.violations[0]})
		}
		if base.releases == 0 || w.reads && base.reads == 0 {
			return rep, fmt.Errorf("workload %s did nothing: %d releases, %d reads", w.name, base.releases, base.reads)
		}
		rep.Points[w.name] = len(base.points)
		for i, p := range base.points {
			for _, e := range events {
				if e.applies == nil || e.applies(p) {
					jobs = append(jobs, job{w, []injection{{e, i}}, p.name})
				}
			}
		}
	}
	singles := jobs
	rng := mrand.New(mrand.NewPCG(o.Seed, 0))
	for range o.Pairs {
		first := singles[rng.IntN(len(singles))]
		// Retries lengthen a disturbed run, so look past its usual end.
		gap := 1 + rng.IntN(rep.Points[first.w.name]+10-first.inject[0].index)
		second := injection{events[rng.IntN(len(events))], first.inject[0].index + gap}
		jobs = append(jobs, job{first.w, []injection{first.inject[0], second}, first.point})
	}
	rep.Runs = len(jobs)

	var mu sync.Mutex
	var wg sync.WaitGroup
	queue := make(chan job)
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for j := range queue {
				r := f.execute(j.w, j.inject...)
				if r.fired == 0 {
					r.violate("point was not reached again: the workload is not deterministic")
				}
				r.mu.Lock()
				found := slices.Clone(r.violations)
				r.mu.Unlock()
				mu.Lock()
				for _, m := range found {
					name := j.inject[0].event.name
					if len(j.inject) > 1 {
						name += fmt.Sprintf(" (and then %s at point %d)", j.inject[1].event.name, j.inject[1].index)
					}
					rep.Violations = append(rep.Violations, Violation{j.w.name, name, j.point, j.inject[0].index, m})
				}
				mu.Unlock()
			}
		})
	}
	for _, j := range jobs {
		queue <- j
	}
	close(queue)
	wg.Wait()
	slices.SortFunc(rep.Violations, func(a, b Violation) int { return strings.Compare(a.String(), b.String()) })
	return rep, nil
}
