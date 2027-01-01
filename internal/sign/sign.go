// Package sign implements hybrid Ed25519 + ML-DSA-65 signed statements.
// Both signatures must verify, so forging one requires breaking both schemes.
package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"

	"github.com/aks3090/weightlease/internal/check"
)

const domain = "weightlease/statement/v1"

type PublicKey struct {
	Ed []byte `json:"ed25519"`
	PQ []byte `json:"mldsa65"`
}

type Key struct {
	Ed ed25519.PrivateKey
	PQ *mldsa.PrivateKey
}

// Statement is a signed, typed payload. Kind is covered by the signatures, so
// a revocation can never be replayed as a policy.
type Statement struct {
	Kind    string `json:"kind"`
	Payload []byte `json:"payload"`
	EdSig   []byte `json:"ed25519_sig"`
	PQSig   []byte `json:"mldsa65_sig"`
}

func Generate() (*Key, error) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &Key{Ed: ed, PQ: pq}, nil
}

type privateKey struct {
	Ed []byte `json:"ed25519_seed"`
	PQ []byte `json:"mldsa65_seed"`
}

// Marshal encodes the private key. The result is secret.
func (k *Key) Marshal() ([]byte, error) {
	return json.Marshal(privateKey{Ed: k.Ed.Seed(), PQ: k.PQ.Bytes()})
}

func ParseKey(b []byte) (*Key, error) {
	var p privateKey
	if err := Decode(b, &p); err != nil {
		return nil, err
	}
	if len(p.Ed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed is %d bytes", len(p.Ed))
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), p.PQ)
	if err != nil {
		return nil, err
	}
	return &Key{Ed: ed25519.NewKeyFromSeed(p.Ed), PQ: pq}, nil
}

func (k *Key) Public() PublicKey {
	return PublicKey{Ed: k.Ed.Public().(ed25519.PublicKey), PQ: k.PQ.PublicKey().Bytes()}
}

func message(kind string, payload []byte) []byte {
	return bytes.Join([][]byte{[]byte(domain), []byte(kind), payload}, []byte{0})
}

func (k *Key) Sign(kind string, v any) (Statement, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return Statement{}, err
	}
	msg := message(kind, payload)
	pq, err := k.PQ.Sign(rand.Reader, msg, &mldsa.Options{Context: domain})
	if err != nil {
		return Statement{}, err
	}
	return Statement{Kind: kind, Payload: payload, EdSig: ed25519.Sign(k.Ed, msg), PQSig: pq}, nil
}

func (p PublicKey) Verify(s Statement, skip check.Set) error {
	msg := message(s.Kind, s.Payload)
	if !skip[check.Signature] {
		if len(p.Ed) != ed25519.PublicKeySize || !ed25519.Verify(p.Ed, msg, s.EdSig) {
			return check.Deny(check.Signature, "Ed25519 signature on %q statement is invalid", s.Kind)
		}
	}
	if !skip[check.PQSignature] {
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.PQ)
		if err != nil {
			return check.Deny(check.PQSignature, "ML-DSA key: %v", err)
		}
		if err := mldsa.Verify(pk, msg, s.PQSig, &mldsa.Options{Context: domain}); err != nil {
			return check.Deny(check.PQSignature, "ML-DSA-65 signature on %q statement is invalid", s.Kind)
		}
	}
	return nil
}

// Decode parses a payload strictly: a misspelled restriction must be an error,
// never a restriction that silently does not apply.
func Decode(payload []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after JSON document")
	}
	return nil
}
