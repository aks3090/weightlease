// Package lab assembles a complete deployment on simulated hardware and
// attacks it, once with every defense on and once with a single defense off.
package lab

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/google/go-sev-guest/kds"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/broker"
	"github.com/aks3090/weightlease/internal/check"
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
	ModelID = "frontier-70b"
	KeyID   = "k1"
	TTL     = 5 * time.Minute
	chunk   = 4 << 10
)

var (
	currentTCB = kds.TCBParts{BlSpl: 4, TeeSpl: 0, SnpSpl: 22, UcodeSpl: 213}
	oldTCB     = kds.TCBParts{BlSpl: 3, TeeSpl: 0, SnpSpl: 8, UcodeSpl: 115}

	// Image stands in for the launch digest of a guest image.
	Image      = sha512.Sum384([]byte("inference-guest v2"))
	OldImage   = sha512.Sum384([]byte("inference-guest v1, known vulnerable"))
	RogueImage = sha512.Sum384([]byte("inference-guest v2 plus weight exfiltration"))
)

// logSource lets the lab swap the log a custodian talks to.
type logSource struct {
	atomic.Pointer[func(context.Context, int64, int64) (tlog.TreeProof, error)]
}

func (l *logSource) Consistency(ctx context.Context, old, size int64) (tlog.TreeProof, error) {
	return (*l.Load())(ctx, old, size)
}

type World struct {
	Skip  check.Set
	Fleet *sim.Fleet

	// A and B are enrolled in us-west and EU in eu-north. Old is enrolled but
	// runs outdated firmware. Stray is genuine hardware nobody enrolled.
	A, B, EU, Old, Stray *sim.Host

	Owner, Platform *sign.Key
	LogSigner       note.Signer
	LogKey          note.Verifier
	BrokerLedger    *ledger.Ledger
	Journal         *ledger.Ledger
	BrokerKeys      *keys.MemStore
	CustodianKeys   *keys.MemStore

	Broker, Custodian *api.Client
	Policy            policy.Model
	FirstPolicy       sign.Statement

	Plain  []byte
	Sealed []byte

	log    logSource
	offset atomic.Int64
	stops  []func()
}

type Options struct {
	Skip check.Set
	Dir  string // when set, ledgers are durable files in Dir
	TTL  time.Duration
}

func (w *World) Now() time.Time          { return time.Now().Add(time.Duration(w.offset.Load())) }
func (w *World) Advance(d time.Duration) { w.offset.Add(int64(d)) }

func (w *World) Close() {
	for i := len(w.stops) - 1; i >= 0; i-- {
		w.stops[i]()
	}
}

func NewWorld(o Options) (w *World, err error) {
	if o.TTL == 0 {
		o.TTL = TTL
	}
	w = &World{Skip: o.Skip, BrokerKeys: &keys.MemStore{}, CustodianKeys: &keys.MemStore{}}
	defer func() {
		if err != nil {
			w.Close()
		}
	}()
	if err := w.buildFleet(); err != nil {
		return nil, err
	}
	if err := w.startServices(o.Dir); err != nil {
		return nil, err
	}
	if err := w.publishInitial(o.TTL); err != nil {
		return nil, err
	}
	return w, w.sealModel()
}

func (w *World) buildFleet() (err error) {
	if w.Fleet, err = sim.NewFleet(time.Now()); err != nil {
		return err
	}
	for _, h := range []struct {
		dst **sim.Host
		tcb kds.TCBParts
	}{{&w.A, currentTCB}, {&w.B, currentTCB}, {&w.EU, currentTCB}, {&w.Old, oldTCB}, {&w.Stray, currentTCB}} {
		if *h.dst, err = w.Fleet.NewHost(Image, h.tcb, 2); err != nil {
			return err
		}
	}
	if w.Owner, err = sign.Generate(); err != nil {
		return err
	}
	if w.Platform, err = sign.Generate(); err != nil {
		return err
	}
	w.LogSigner, w.LogKey, err = newLogKey("platform-log")
	return err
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

func (w *World) verifier() *attest.Verifier {
	return &attest.Verifier{AMDRoots: w.Fleet.AMDRoots(), GPURoots: w.Fleet.GPURoots(), Now: w.Now, Skip: w.Skip}
}

func (w *World) state() *policy.State {
	return &policy.State{Owner: w.Owner.Public(), Platform: w.Platform.Public(), Skip: w.Skip}
}

func (w *World) openLedger(dir, name string, s note.Signer) (*ledger.Ledger, error) {
	path := ""
	if dir != "" {
		path = filepath.Join(dir, name)
	}
	l, err := ledger.Open(path, s)
	if err == nil {
		w.stops = append(w.stops, func() { l.Close() })
	}
	return l, err
}

func (w *World) startServices(dir string) (err error) {
	if w.BrokerLedger, err = w.openLedger(dir, "broker.log", w.LogSigner); err != nil {
		return err
	}
	journalSigner, _, err := newLogKey("customer-journal")
	if err != nil {
		return err
	}
	if w.Journal, err = w.openLedger(dir, "custodian.log", journalSigner); err != nil {
		return err
	}
	b, err := broker.New(w.verifier(), w.state(), w.BrokerLedger, w.BrokerKeys)
	if err != nil {
		return err
	}
	base, stop, err := api.Serve(b.Handler())
	if err != nil {
		return err
	}
	w.stops = append(w.stops, stop)
	w.Broker = api.NewClient(base)

	src := w.Broker.Consistency
	w.log.Store(&src)
	c, err := custodian.New(custodian.Config{Verifier: w.verifier(), State: w.state(), Journal: w.Journal,
		Store: w.CustodianKeys, LogKey: w.LogKey, Log: &w.log})
	if err != nil {
		return err
	}
	if base, stop, err = api.Serve(c.Handler()); err != nil {
		return err
	}
	w.stops = append(w.stops, stop)
	w.Custodian = api.NewClient(base)
	return nil
}

func host(h *sim.Host, site string) policy.Host {
	return policy.Host{ChipID: h.ID(), Site: site, GPUs: h.GPUIDs()}
}

func (w *World) publishInitial(ttl time.Duration) error {
	if err := w.Publish(w.Platform, policy.KindInventory, policy.Inventory{Version: 1, Hosts: []policy.Host{
		host(w.A, "us-west"), host(w.B, "us-west"), host(w.Old, "us-west"), host(w.EU, "eu-north"),
	}}); err != nil {
		return err
	}
	w.Policy = policy.Model{
		ModelID: ModelID, Version: 1, KeyID: KeyID,
		Measurements: []string{hex.EncodeToString(OldImage[:]), hex.EncodeToString(Image[:])},
		MinTCB:       policy.TCB{Bootloader: 4, SNP: 20, Microcode: 200},
		Sites:        []string{"us-west"}, MinGPUs: 2, TTLSeconds: int(ttl / time.Second),
	}
	var err error
	if w.FirstPolicy, err = w.Owner.Sign(policy.KindPolicy, w.Policy); err != nil {
		return err
	}
	if err := w.Send(w.FirstPolicy); err != nil {
		return err
	}
	w.Policy.Version, w.Policy.Measurements = 2, w.Policy.Measurements[1:]
	return w.Publish(w.Owner, policy.KindPolicy, w.Policy)
}

func (w *World) sealModel() error {
	p, err := w.BrokerKeys.Create(KeyID)
	if err != nil {
		return err
	}
	c, err := w.CustodianKeys.Create(KeyID)
	if err != nil {
		return err
	}
	kek, err := keys.DeriveKEK(p, c, ModelID, KeyID)
	if err != nil {
		return err
	}
	var names []string
	var data [][]byte
	for i := range 4 {
		t := make([]byte, 16<<10)
		rand.Read(t)
		names, data = append(names, fmt.Sprintf("model.layers.%d.weight", i)), append(data, t)
	}
	if w.Plain, err = container.EncodeSafetensors(names, data); err != nil {
		return err
	}
	var out container.Buffer
	err = container.Seal(&out, bytes.NewReader(w.Plain), int64(len(w.Plain)), ModelID, KeyID, kek, chunk, 0)
	w.Sealed = out.B
	return err
}

// Publish signs v and sends it to both services, customer first: tightening
// takes effect as soon as either one has it.
func (w *World) Publish(k *sign.Key, kind string, v any) error {
	st, err := k.Sign(kind, v)
	if err != nil {
		return err
	}
	return w.Send(st)
}

func (w *World) Send(st sign.Statement) error {
	var ack api.Ack
	if err := w.Custodian.Call(context.Background(), "/v1/statements", st, &ack); err != nil {
		return err
	}
	return w.Broker.Call(context.Background(), "/v1/statements", st, &ack)
}

func (w *World) Keeper(h keeper.Attester) *keeper.Keeper {
	return &keeper.Keeper{Host: h, Broker: w.Broker, Custodian: w.Custodian, Now: w.Now, Skip: w.Skip}
}
