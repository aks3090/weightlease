package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/aks3090/weightlease/internal/check"
)

// Claims are facts established by signatures. Whether they are acceptable is
// the policy package's decision.
type Claims struct {
	ChipID       string
	Measurement  string
	ReportedTCB  kds.TCBParts
	CommittedTCB kds.TCBParts
	LaunchTCB    kds.TCBParts
	Debug        bool
	MigrationMA  bool
	VMPL         uint32
	Product      string
	Binding      string // hex REPORT_DATA
	GPUs         []GPUClaims
}

type GPUClaims struct {
	DeviceID string `json:"device_id"`
	Nonce    []byte `json:"nonce"`
	CCMode   string `json:"cc_mode"` // "on", "devtools" or "off"
}

type GPUEvidence struct {
	Claims []byte `json:"claims"`
	Cert   []byte `json:"cert"`
	Sig    []byte `json:"sig"`
}

type Verifier struct {
	AMDRoots map[string][]*trust.AMDRootCerts // nil means AMD's published roots
	GPURoots *x509.CertPool
	Now      func() time.Time
	Skip     check.Set
}

// Verify authenticates evidence and its binding to s.
func (v *Verifier) Verify(ev Evidence, s Session) (*Claims, error) {
	c, err := v.VerifyCPU(ev.Report, ev.VCEK)
	if err != nil {
		return nil, err
	}
	want := s.ReportData(ev.GPUs)
	if !v.Skip[check.SessionBinding] && c.Binding != hex.EncodeToString(want[:]) {
		return nil, check.Deny(check.SessionBinding, "REPORT_DATA does not commit to this session key and GPU evidence")
	}
	nonce := s.GPUNonce()
	for i, g := range ev.GPUs {
		claims, err := v.verifyGPU(g)
		if err != nil {
			return nil, err
		}
		if !v.Skip[check.GPUNonce] && !bytes.Equal(claims.Nonce, nonce) {
			return nil, check.Deny(check.GPUNonce, "GPU %d evidence answers a different challenge", i)
		}
		c.GPUs = append(c.GPUs, *claims)
	}
	return c, nil
}

// VerifyCPU authenticates a raw SEV-SNP report against its VCEK certificate.
func (v *Verifier) VerifyCPU(report, vcek []byte) (*Claims, error) {
	r, err := abi.ReportToProto(report)
	if err != nil {
		return nil, check.Deny(check.ReportSig, "malformed SNP report: %v", err)
	}
	// Only per-chip VCEK signatures identify hardware. A VLEK is shared by a
	// provider's fleet and could not be matched to one enrolled machine.
	info, err := abi.ParseSignerInfo(r.GetSignerInfo())
	if err != nil || info.SigningKey != abi.VcekReportSigner {
		return nil, check.Deny(check.ReportSig, "report is not VCEK-signed")
	}
	cert, err := x509.ParseCertificate(vcek)
	if err != nil {
		return nil, check.Deny(check.ReportSig, "malformed VCEK certificate: %v", err)
	}
	ext, err := kds.VcekCertificateExtensions(cert)
	if err != nil {
		return nil, check.Deny(check.ReportSig, "VCEK extensions: %v", err)
	}
	// Turin packs TCB_VERSION differently; decoding it with this layout would
	// compare the wrong components, so refuse rather than guess.
	if !strings.HasPrefix(ext.ProductName, "Milan") && !strings.HasPrefix(ext.ProductName, "Genoa") {
		return nil, check.Deny(check.ReportSig, "unsupported product %q", ext.ProductName)
	}
	err = verify.SnpAttestation(
		&spb.Attestation{Report: r, CertificateChain: &spb.CertificateChain{VcekCert: vcek}},
		&verify.Options{DisableCertFetching: true, TrustedRoots: v.AMDRoots, Now: v.Now()})
	if err != nil {
		return nil, check.Deny(check.ReportSig, "%v", err)
	}
	// verify.SnpAttestation proves only that *some* genuine chip signed the
	// report. Without this comparison a key leaked from any machine could sign
	// a report claiming to be an enrolled one, or a newer firmware level.
	if !v.Skip[check.CertBinding] {
		if !bytes.Equal(r.GetChipId(), ext.HWID) {
			return nil, check.Deny(check.CertBinding, "report CHIP_ID differs from the VCEK's hardware ID")
		}
		if kds.TCBVersion(r.GetReportedTcb()) != ext.TCBVersion {
			return nil, check.Deny(check.CertBinding, "report TCB differs from the TCB its VCEK was issued for")
		}
	}
	guest, err := abi.ParseSnpPolicy(r.GetPolicy())
	if err != nil {
		return nil, check.Deny(check.ReportSig, "guest policy: %v", err)
	}
	return &Claims{
		ChipID:       hex.EncodeToString(r.GetChipId()),
		Measurement:  hex.EncodeToString(r.GetMeasurement()),
		ReportedTCB:  kds.DecomposeTCBVersion(kds.TCBVersion(r.GetReportedTcb())),
		CommittedTCB: kds.DecomposeTCBVersion(kds.TCBVersion(r.GetCommittedTcb())),
		LaunchTCB:    kds.DecomposeTCBVersion(kds.TCBVersion(r.GetLaunchTcb())),
		Debug:        guest.Debug,
		MigrationMA:  guest.MigrateMA,
		VMPL:         r.GetVmpl(),
		Product:      ext.ProductName,
		Binding:      hex.EncodeToString(r.GetReportData()),
	}, nil
}

func (v *Verifier) verifyGPU(g GPUEvidence) (*GPUClaims, error) {
	cert, err := x509.ParseCertificate(g.Cert)
	if err != nil {
		return nil, check.Deny(check.GPUSig, "malformed device certificate: %v", err)
	}
	if v.GPURoots == nil {
		return nil, check.Deny(check.GPUSig, "no GPU roots configured")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots: v.GPURoots, CurrentTime: v.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, check.Deny(check.GPUSig, "device certificate: %v", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	digest := sha512.Sum384(g.Claims)
	if !ok || !ecdsa.VerifyASN1(pub, digest[:], g.Sig) {
		return nil, check.Deny(check.GPUSig, "evidence signature is invalid")
	}
	var c GPUClaims
	if err := json.Unmarshal(g.Claims, &c); err != nil {
		return nil, check.Deny(check.GPUSig, "malformed claims: %v", err)
	}
	if c.DeviceID == "" || c.DeviceID != cert.Subject.CommonName {
		return nil, check.Deny(check.GPUSig, "claimed device ID differs from its certificate")
	}
	return &c, nil
}
