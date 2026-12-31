// Package attest verifies composite CPU + GPU attestation evidence.
//
// CPU evidence is a genuine-format AMD SEV-SNP report checked with go-sev-guest.
// GPU evidence uses a simplified signed-claims format, NOT NVIDIA's SPDM
// format: see docs/THREAT_MODEL.md.
package attest

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
)

// Session is everything one attestation must be bound to. Both verifiers
// contribute a nonce, so a single report proves freshness to each of them
// without either having to trust the other's challenge.
type Session struct {
	BrokerNonce    []byte `json:"broker_nonce"`
	CustodianNonce []byte `json:"custodian_nonce"`
	ModelID        string `json:"model_id"`
	KEMKey         []byte `json:"kem_key"`
}

type Evidence struct {
	Report []byte        `json:"snp_report"`
	VCEK   []byte        `json:"vcek_cert"`
	GPUs   []GPUEvidence `json:"gpus"`
}

func put(h hash.Hash, fields ...[]byte) {
	var n [8]byte
	for _, f := range fields {
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write(f)
	}
}

// GPUNonce is the challenge each GPU signs.
func (s Session) GPUNonce() []byte {
	h := sha256.New()
	put(h, []byte("weightlease/gpu-nonce/v1"), s.BrokerNonce, s.CustodianNonce)
	return h.Sum(nil)
}

// ReportData is the value the guest places in REPORT_DATA. It commits the CPU
// report to the session key and to the exact GPU evidence presented with it.
func (s Session) ReportData(gpus []GPUEvidence) [64]byte {
	h := sha512.New()
	put(h, []byte("weightlease/report-data/v1"), s.BrokerNonce, s.CustodianNonce, []byte(s.ModelID), s.KEMKey)
	for _, g := range gpus {
		put(h, g.Claims, g.Cert, g.Sig)
	}
	return [64]byte(h.Sum(nil))
}
