package lab

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/api"
	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/container"
	"github.com/aks3090/weightlease/internal/keeper"
	"github.com/aks3090/weightlease/internal/keys"
	"github.com/aks3090/weightlease/internal/ledger"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
	"github.com/aks3090/weightlease/internal/sim"
)

// Attack is one adversary strategy. Run returns nil only if the attacker
// reached its goal, which for key release means decrypting the real weights.
type Attack struct {
	Name    string
	Story   string
	Defense check.Name // the check that must stop it; "" for an accepted gap
	Run     func(*World) error
}

// Result reports both runs of an attack.
type Result struct {
	Attack
	Defended error // outcome with every defense on
	Ablated  error // outcome with only Defense off
}

// OK reports whether the attack behaved as documented: stopped by the named
// check, and successful once that check alone is removed.
func (r Result) OK() bool {
	if r.Defense == "" {
		return r.Defended == nil
	}
	return check.Of(r.Defended) == r.Defense && r.Ablated == nil
}

func Execute(a Attack) (Result, error) {
	r := Result{Attack: a}
	run := func(skip check.Set) (error, error) {
		w, err := NewWorld(Options{Skip: skip})
		if err != nil {
			return nil, fmt.Errorf("build lab: %w", err)
		}
		defer w.Close()
		return a.Run(w), nil
	}
	var err error
	if r.Defended, err = run(nil); err != nil || a.Defense == "" {
		return r, err
	}
	r.Ablated, err = run(check.Set{a.Defense: true})
	return r, err
}

var ctx = context.Background()

func (w *World) session() (attest.Session, hpke.PrivateKey, error) {
	return keeper.NewSession(ctx, w.Broker, w.Custodian, ModelID)
}

// decrypt succeeds only if kek opens the real weights.
func (w *World) decrypt(kek []byte) error {
	r, err := container.Open(bytes.NewReader(w.Sealed), kek)
	if err != nil {
		return err
	}
	got := &container.Buffer{B: make([]byte, len(w.Plain))}
	if err := r.DecryptTo(got, 0); err != nil {
		return err
	}
	if !bytes.Equal(got.B, w.Plain) {
		return errors.New("plaintext mismatch")
	}
	return nil
}

func (w *World) steal(s attest.Session, sk hpke.PrivateKey, ev attest.Evidence) error {
	_, kek, err := keeper.Redeem(ctx, w.Broker, w.Custodian, s, sk, ev)
	if err != nil {
		return err
	}
	return w.decrypt(kek)
}

// stealFrom runs the normal protocol from a host the attacker controls.
func (w *World) stealFrom(h *sim.Host) error {
	s, sk, err := w.session()
	if err != nil {
		return err
	}
	ev, err := h.Attest(s)
	if err != nil {
		return err
	}
	return w.steal(s, sk, ev)
}

// forgePolicy publishes a policy admitting the rogue image, signed with k.
func (w *World) forgePolicy(k *sign.Key) error {
	p := w.Policy
	p.Version, p.Measurements = 99, []string{hex.EncodeToString(RogueImage[:])}
	if err := w.Publish(k, policy.KindPolicy, p); err != nil {
		return err
	}
	h := *w.B
	h.Measurement = RogueImage
	return w.stealFrom(&h)
}

// insiderLease is what a malicious platform operator can assemble alone: its
// own key share and a lease it wrote, for evidence from a colluding guest.
func (w *World) insiderLease(edit func(*api.Lease)) (req api.CustodyRequest, sk hpke.PrivateKey, err error) {
	s, sk, err := w.session()
	if err != nil {
		return req, nil, err
	}
	ev, err := w.B.Attest(s)
	if err != nil {
		return req, nil, err
	}
	claims, err := w.verifier().Verify(ev, s)
	if err != nil {
		return req, nil, err
	}
	l := api.NewLease(&w.Policy, claims, w.Now())
	if edit != nil {
		edit(l)
	}
	req.ReleaseRequest = api.ReleaseRequest{Session: s, Evidence: ev}
	req.Record, err = json.Marshal(api.Record{Lease: l})
	return req, sk, err
}

func (w *World) insiderRedeem(req api.CustodyRequest, sk hpke.PrivateKey) error {
	_, customer, err := keeper.RedeemCustody(ctx, w.Custodian, sk, req)
	if err != nil {
		return err
	}
	platform, err := w.BrokerKeys.Share(ctx, KeyID)
	if err != nil {
		return err
	}
	kek, err := keys.DeriveKEK(platform, customer, ModelID, KeyID)
	if err != nil {
		return err
	}
	return w.decrypt(kek)
}

// logTo appends req.Record to l and fills in a valid proof.
func logTo(l *ledger.Ledger, req *api.CustodyRequest) error {
	idx, err := l.Write(req.Record)
	if err != nil {
		return err
	}
	if err := l.Sync(idx); err != nil {
		return err
	}
	cp, head, err := l.Checkpoint()
	if err != nil {
		return err
	}
	p, err := l.Inclusion(idx, head.Size)
	req.Proof = api.LogProof{Index: idx, Checkpoint: cp, Hashes: p}
	return err
}

func Attacks() []Attack {
	return []Attack{
		{"evidence-replay", "A session key stolen after a past release is replayed with its old evidence.", check.Nonce,
			func(w *World) error {
				s, sk, err := w.session()
				if err != nil {
					return err
				}
				ev, err := w.A.Attest(s)
				if err != nil {
					return err
				}
				if err := w.steal(s, sk, ev); err != nil {
					return fmt.Errorf("setup: legitimate release failed: %v", err)
				}
				return w.steal(s, sk, ev)
			}},
		{"session-key-swap", "The host intercepts honest evidence and substitutes its own encryption key.", check.SessionBinding,
			func(w *World) error {
				s, _, err := w.session()
				if err != nil {
					return err
				}
				ev, err := w.A.Attest(s)
				if err != nil {
					return err
				}
				sk, err := keys.KEM().GenerateKey()
				if err != nil {
					return err
				}
				s.KEMKey = sk.PublicKey().Bytes()
				return w.steal(s, sk, ev)
			}},
		{"rogue-guest-image", "An enrolled host boots a guest image with an exfiltration backdoor.", check.Measurement,
			func(w *World) error {
				h := *w.B
				h.Measurement = RogueImage
				return w.stealFrom(&h)
			}},
		{"debuggable-guest", "The approved image is launched with host debugging enabled.", check.GuestPolicy,
			func(w *World) error {
				h := *w.B
				h.Debug = true
				return w.stealFrom(&h)
			}},
		{"firmware-downgrade", "An enrolled host runs firmware with known SEV-SNP vulnerabilities.", check.MinTCB,
			func(w *World) error { return w.stealFrom(w.Old) }},
		{"leaked-key-stray-chip", "TEE.fail-style: a key extracted from a genuine chip bought elsewhere signs a perfect report.", check.Enrolled,
			func(w *World) error { return w.stealFrom(w.Stray) }},
		{"leaked-key-impersonation", "The same leaked key signs a report claiming an enrolled machine's CHIP_ID.", check.CertBinding,
			func(w *World) error {
				h := *w.Stray
				h.ChipID, h.GPUs = w.A.ChipID, w.A.GPUs
				return w.stealFrom(&h)
			}},
		{"leaked-key-after-revocation", "The key came from an enrolled chip, and the operator has since revoked it.", check.Revoked,
			func(w *World) error {
				if err := w.Publish(w.Platform, policy.KindRevocation,
					policy.Revocation{Kind: "chip", Value: w.A.ID(), Reason: "attestation key extracted"}); err != nil {
					return err
				}
				return w.stealFrom(w.A)
			}},
		{"gpu-relay", "A guest whose own GPUs are unprotected presents another host's GPU evidence.", check.Pairing,
			func(w *World) error {
				h := *w.B
				h.GPUs = w.A.GPUs
				return w.stealFrom(&h)
			}},
		{"gpu-evidence-replay", "GPU evidence recorded before confidential mode was turned off is reused.", check.GPUNonce,
			func(w *World) error {
				old, _, err := w.session()
				if err != nil {
					return err
				}
				stale, err := w.B.Attest(old)
				if err != nil {
					return err
				}
				s, sk, err := w.session()
				if err != nil {
					return err
				}
				ev, err := w.B.AttestWith(s, stale.GPUs)
				if err != nil {
					return err
				}
				return w.steal(s, sk, ev)
			}},
		{"gpu-devtools-mode", "The GPU attests honestly that it is in devtools mode, where memory is readable.", check.GPUMode,
			func(w *World) error {
				w.B.GPUs[0].Mode = "devtools"
				return w.stealFrom(w.B)
			}},
		{"wrong-jurisdiction", "A healthy, enrolled host outside the owner's allowed sites asks for the key.", check.Site,
			func(w *World) error { return w.stealFrom(w.EU) }},
		{"policy-rollback", "An old, validly signed policy that allowed a vulnerable image is replayed.", check.PolicyRollback,
			func(w *World) error {
				if err := w.Send(w.FirstPolicy); err != nil {
					return err
				}
				h := *w.B
				h.Measurement = OldImage
				return w.stealFrom(&h)
			}},
		{"quantum-policy-forgery", "An attacker who has broken Ed25519 signs a policy for a rogue image.", check.PQSignature,
			func(w *World) error {
				k, err := sign.Generate()
				if err != nil {
					return err
				}
				k.Ed = w.Owner.Ed
				return w.forgePolicy(k)
			}},
		{"lattice-policy-forgery", "An attacker who has broken ML-DSA signs a policy for a rogue image.", check.Signature,
			func(w *World) error {
				k, err := sign.Generate()
				if err != nil {
					return err
				}
				k.PQ = w.Owner.PQ
				return w.forgePolicy(k)
			}},
		{"covert-release", "A platform insider redeems a release that was never logged.", check.LogInclusion,
			func(w *World) error {
				req, sk, err := w.insiderLease(nil)
				if err != nil {
					return err
				}
				cp, _, err := w.BrokerLedger.Checkpoint()
				if err != nil {
					return err
				}
				req.Proof = api.LogProof{Index: 0, Checkpoint: cp}
				return w.insiderRedeem(req, sk)
			}},
		{"false-log-entry", "A platform insider logs the release as if it happened on a different machine.", check.LeaseMatch,
			func(w *World) error {
				req, sk, err := w.insiderLease(func(l *api.Lease) { l.ChipID = w.A.ID() })
				if err != nil {
					return err
				}
				if err := logTo(w.BrokerLedger, &req); err != nil {
					return err
				}
				return w.insiderRedeem(req, sk)
			}},
		{"split-view-log", "A platform insider logs the release only in a forked copy of the log.", check.LogConsistency,
			func(w *World) error {
				if err := w.stealFrom(w.A); err != nil {
					return fmt.Errorf("setup: legitimate release failed: %v", err)
				}
				fork, err := ledger.Open("", w.LogSigner)
				if err != nil {
					return err
				}
				for range len(w.BrokerLedger.Records()) + 2 {
					if _, err := fork.Write([]byte(`{}`)); err != nil {
						return err
					}
				}
				req, sk, err := w.insiderLease(nil)
				if err != nil {
					return err
				}
				if err := logTo(fork, &req); err != nil {
					return err
				}
				src := func(_ context.Context, old, size int64) (tlog.TreeProof, error) { return fork.Consistency(old, size) }
				w.log.Store(&src)
				return w.insiderRedeem(req, sk)
			}},
		{"chunk-transplant", "A storage attacker swaps two encrypted chunks to corrupt the model silently.", check.ChunkPosition,
			func(w *World) error {
				g, err := w.Keeper(w.A).Acquire(ctx, ModelID)
				if err != nil {
					return err
				}
				bad := bytes.Clone(w.Sealed)
				n := len(bad)
				last := (len(w.Plain)-1)%chunk + 1 + 16
				x, y := bad[n-last-2*(chunk+16):n-last-(chunk+16)], bad[n-last-(chunk+16):n-last]
				tmp := bytes.Clone(x)
				copy(x, y)
				copy(y, tmp)
				r, err := g.Open(bytes.NewReader(bad))
				if err != nil {
					return err
				}
				r.Skip = w.Skip
				got := &container.Buffer{B: make([]byte, len(w.Plain))}
				if err := r.DecryptTo(got, 0); err != nil {
					return err
				}
				if bytes.Equal(got.B, w.Plain) {
					return errors.New("weights were not altered")
				}
				return nil
			}},
		{"lease-overstay", "A guest keeps serving weights after revocation by never renewing.", check.LeaseExpiry,
			func(w *World) error {
				g, err := w.Keeper(w.A).Acquire(ctx, ModelID)
				if err != nil {
					return err
				}
				r, err := g.Open(bytes.NewReader(w.Sealed))
				if err != nil {
					return err
				}
				if err := w.Publish(w.Owner, policy.KindRevocation,
					policy.Revocation{Kind: "model", Value: ModelID, Reason: "license ended"}); err != nil {
					return err
				}
				w.Advance(TTL)
				_, err = r.ReadAt(make([]byte, 64), 0)
				return err
			}},
		{"leaked-key-enrolled-chip", "ACCEPTED GAP: a key extracted from an enrolled, unrevoked chip, beside its real GPUs.", "",
			func(w *World) error {
				h := *w.A // the attacker signs whatever it likes with A's genuine key
				return w.stealFrom(&h)
			}},
	}
}
