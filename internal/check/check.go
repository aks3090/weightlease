// Package check names every security decision WeightLease makes, so a denial
// always says which defense fired and the attack lab can ablate one at a time.
package check

import (
	"errors"
	"fmt"
)

type Name string

const (
	Nonce          Name = "nonce_freshness"
	ReportSig      Name = "report_signature"
	CertBinding    Name = "cert_binding"
	SessionBinding Name = "session_binding"
	GPUSig         Name = "gpu_signature"
	GPUNonce       Name = "gpu_nonce"
	GPUMode        Name = "gpu_cc_mode"
	GPUCount       Name = "gpu_count"
	Measurement    Name = "measurement"
	GuestPolicy    Name = "guest_policy"
	MinTCB         Name = "min_tcb"
	Enrolled       Name = "enrolled"
	Pairing        Name = "cpu_gpu_pairing"
	Site           Name = "site"
	Revoked        Name = "revoked"
	PolicyRollback Name = "policy_rollback"
	NoPolicy       Name = "no_policy"
	Signature      Name = "statement_signature"
	PQSignature    Name = "pq_signature"
	LeaseMatch     Name = "lease_match"
	LogInclusion   Name = "log_inclusion"
	LogConsistency Name = "log_consistency"
	LeaseExpiry    Name = "lease_expiry"
	ChunkPosition  Name = "chunk_position"
)

// Denied is a decision, not a fault: the request was understood and refused.
type Denied struct {
	Check  Name   `json:"check"`
	Reason string `json:"reason"`
}

func (d *Denied) Error() string { return fmt.Sprintf("denied by %s: %s", d.Check, d.Reason) }

func Deny(n Name, format string, args ...any) error {
	return &Denied{Check: n, Reason: fmt.Sprintf(format, args...)}
}

// Of returns the check that denied err, or "" if err is not a denial.
func Of(err error) Name {
	var d *Denied
	if errors.As(err, &d) {
		return d.Check
	}
	return ""
}

// Set lists disabled checks. Only the attack lab builds a non-empty Set.
type Set map[Name]bool
