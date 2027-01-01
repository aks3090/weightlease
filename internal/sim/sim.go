// Package sim provides simulated confidential hardware.
//
// CPU reports use the real SEV-SNP binary format and pass through the same
// verification code as reports from AMD silicon, but chain to a throwaway root
// created in this process. GPU evidence is a simplified stand-in for NVIDIA's.
// Services must never be configured to trust these roots.
package sim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/aks3090/weightlease/internal/attest"
)

const (
	productLine = "Milan"
	productName = "Milan-B1"
)

// amdCA is a stand-in for AMD's ARK and ASK. go-sev-guest insists on AMD's
// exact certificate profile, so the names are copied but the keys are ours.
type amdCA struct {
	ark, ask *x509.Certificate
	askKey   *rsa.PrivateKey
}

// RSA key generation is slow, so every fleet in a process shares one CA.
var sharedCA = sync.OnceValues(newAMDCA)

func amdName(cn string) pkix.Name {
	return pkix.Name{
		Country: []string{"US"}, Province: []string{"CA"}, Locality: []string{"Santa Clara"},
		Organization: []string{"Advanced Micro Devices"}, OrganizationalUnit: []string{"Engineering"},
		CommonName: cn,
	}
}

func newAMDCA() (*amdCA, error) {
	now := time.Now()
	root := func(cn string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: serial(), Subject: amdName(cn),
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(25, 0, 0),
			SignatureAlgorithm: x509.SHA384WithRSAPSS, KeyUsage: x509.KeyUsageCertSign,
			IsCA: true, BasicConstraintsValid: true,
			CRLDistributionPoints: []string{kds.CrlLinkByKey(productLine, abi.VcekReportSigner)},
		}
	}
	arkKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	askKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	ark := root("ARK-" + productLine)
	if ark, err = issue(ark, ark, arkKey.Public(), arkKey); err != nil {
		return nil, err
	}
	ask, err := issue(root("SEV-"+productLine), ark, askKey.Public(), arkKey)
	return &amdCA{ark: ark, ask: ask, askKey: askKey}, err
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

func issue(tmpl, parent *x509.Certificate, pub, key any) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

type Fleet struct {
	amd   *amdCA
	gpuCA *x509.Certificate
	gpuSK *ecdsa.PrivateKey
	now   time.Time
}

func NewFleet(now time.Time) (*Fleet, error) {
	amd, err := sharedCA()
	if err != nil {
		return nil, err
	}
	sk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	f := &Fleet{amd: amd, gpuSK: sk, now: now}
	tmpl := f.gpuTemplate("SIMULATED GPU Root")
	tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	f.gpuCA, err = issue(tmpl, tmpl, sk.Public(), sk)
	return f, err
}

func (f *Fleet) gpuTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.AddDate(5, 0, 0)}
}

func (f *Fleet) AMDRoots() map[string][]*trust.AMDRootCerts {
	r := trust.AMDRootCertsProduct(productLine)
	r.ProductCerts = &trust.ProductCerts{Ark: f.amd.ark, Ask: f.amd.ask}
	return map[string][]*trust.AMDRootCerts{productLine: {r}}
}

func (f *Fleet) GPURoots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(f.gpuCA)
	return p
}

// Roots are the trust anchors of a simulated fleet, in DER.
type Roots struct {
	ARK []byte `json:"simulated_ark"`
	ASK []byte `json:"simulated_ask"`
	GPU []byte `json:"simulated_gpu_root"`
}

func (f *Fleet) Roots() Roots {
	return Roots{ARK: f.amd.ark.Raw, ASK: f.amd.ask.Raw, GPU: f.gpuCA.Raw}
}

// Load returns the roots in the form the verifier takes.
func (r Roots) Load() (map[string][]*trust.AMDRootCerts, *x509.CertPool, error) {
	var certs [3]*x509.Certificate
	for i, der := range [][]byte{r.ARK, r.ASK, r.GPU} {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		certs[i] = c
	}
	f := Fleet{amd: &amdCA{ark: certs[0], ask: certs[1]}, gpuCA: certs[2]}
	return f.AMDRoots(), f.GPURoots(), nil
}

// Host is one machine. Its fields are what an attacker holding the chip's
// signing key can claim, so the lab forges reports by editing a copy.
type Host struct {
	ChipID      [64]byte
	TCB         kds.TCBParts
	LaunchTCB   kds.TCBParts // firmware level when the guest started
	Measurement [48]byte
	Debug       bool
	GPUs        []*GPU

	vcek []byte
	key  *ecdsa.PrivateKey
}

// vcekExtensions encodes the chip identity AMD certifies in each VCEK.
func vcekExtensions(tcb kds.TCBParts, hwid []byte) (exts []pkix.Extension, err error) {
	add := func(id asn1.ObjectIdentifier, v any, params string) {
		b, e := asn1.MarshalWithParams(v, params)
		if e != nil {
			err = e
		}
		exts = append(exts, pkix.Extension{Id: id, Value: b})
	}
	add(kds.OidStructVersion, 0, "")
	add(kds.OidProductName1, productName, "ia5")
	add(kds.OidBlSpl, int(tcb.BlSpl), "")
	add(kds.OidTeeSpl, int(tcb.TeeSpl), "")
	add(kds.OidSpl4, 0, "")
	add(kds.OidSpl5, 0, "")
	add(kds.OidSpl6, 0, "")
	add(kds.OidSpl7, 0, "")
	add(kds.OidSnpSpl, int(tcb.SnpSpl), "")
	add(kds.OidUcodeSpl, int(tcb.UcodeSpl), "")
	add(kds.OidHwid, hwid, "")
	return exts, err
}

func (f *Fleet) NewHost(measurement [48]byte, tcb kds.TCBParts, gpus int) (*Host, error) {
	h := &Host{Measurement: measurement, TCB: tcb, LaunchTCB: tcb}
	rand.Read(h.ChipID[:])
	var err error
	if h.key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		return nil, err
	}
	exts, err := vcekExtensions(tcb, h.ChipID[:])
	if err != nil {
		return nil, err
	}
	cert, err := issue(&x509.Certificate{
		SerialNumber: big.NewInt(0), Subject: amdName("SEV-VCEK"),
		NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.AddDate(7, 0, 0),
		SignatureAlgorithm: x509.SHA384WithRSAPSS, ExtraExtensions: exts,
	}, f.amd.ask, h.key.Public(), f.amd.askKey)
	if err != nil {
		return nil, err
	}
	h.vcek = cert.Raw
	for range gpus {
		g, err := f.newGPU()
		if err != nil {
			return nil, err
		}
		h.GPUs = append(h.GPUs, g)
	}
	return h, nil
}

type savedDevice struct {
	ID   string `json:"id,omitempty"`
	Cert []byte `json:"cert"`
	Key  []byte `json:"key"`
}

type savedHost struct {
	Chip        savedDevice   `json:"chip"`
	GPUs        []savedDevice `json:"gpus"`
	ChipID      []byte        `json:"chip_id"`
	Measurement []byte        `json:"measurement"`
	TCB         kds.TCBParts  `json:"tcb"`
}

// Marshal saves a simulated machine, including its signing keys, so that a
// guest in another process can attest as that machine.
func (h *Host) Marshal() ([]byte, error) {
	key, err := x509.MarshalECPrivateKey(h.key)
	if err != nil {
		return nil, err
	}
	s := savedHost{Chip: savedDevice{Cert: h.vcek, Key: key}, ChipID: h.ChipID[:], Measurement: h.Measurement[:], TCB: h.TCB}
	for _, g := range h.GPUs {
		if key, err = x509.MarshalECPrivateKey(g.key); err != nil {
			return nil, err
		}
		s.GPUs = append(s.GPUs, savedDevice{ID: g.ID, Cert: g.cert, Key: key})
	}
	return json.Marshal(s)
}

func ParseHost(b []byte) (*Host, error) {
	var s savedHost
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	h := &Host{TCB: s.TCB, LaunchTCB: s.TCB, vcek: s.Chip.Cert}
	if copy(h.ChipID[:], s.ChipID) != len(h.ChipID) || copy(h.Measurement[:], s.Measurement) != len(h.Measurement) {
		return nil, errors.New("truncated simulated host")
	}
	var err error
	if h.key, err = x509.ParseECPrivateKey(s.Chip.Key); err != nil {
		return nil, err
	}
	for _, d := range s.GPUs {
		g := &GPU{ID: d.ID, Mode: "on", cert: d.Cert}
		if g.key, err = x509.ParseECPrivateKey(d.Key); err != nil {
			return nil, err
		}
		h.GPUs = append(h.GPUs, g)
	}
	return h, nil
}

func (h *Host) ID() string { return hex.EncodeToString(h.ChipID[:]) }

func (h *Host) GPUIDs() (ids []string) {
	for _, g := range h.GPUs {
		ids = append(ids, g.ID)
	}
	return ids
}

// Report returns a signed SEV-SNP report carrying data in REPORT_DATA.
// Offsets are from the ATTESTATION_REPORT structure in AMD's SEV-SNP ABI.
func (h *Host) Report(data [64]byte) ([]byte, error) {
	tcb, err := kds.ComposeTCBParts(h.TCB)
	if err != nil {
		return nil, err
	}
	r := make([]byte, abi.ReportSize)
	le := binary.LittleEndian
	le.PutUint32(r[0x00:], 2) // report version
	le.PutUint64(r[0x08:], abi.SnpPolicyToBytes(abi.SnpPolicy{SMT: true, Debug: h.Debug}))
	le.PutUint32(r[0x34:], 1) // ECDSA P-384 with SHA-384
	le.PutUint64(r[0x38:], uint64(tcb))
	le.PutUint32(r[0x48:], abi.ComposeSignerInfo(abi.SignerInfo{SigningKey: abi.VcekReportSigner}))
	copy(r[0x50:], data[:])
	copy(r[0x90:], h.Measurement[:])
	le.PutUint64(r[0x180:], uint64(tcb)) // reported
	copy(r[0x1A0:], h.ChipID[:])
	le.PutUint64(r[0x1E0:], uint64(tcb)) // committed
	launch, err := kds.ComposeTCBParts(h.LaunchTCB)
	if err != nil {
		return nil, err
	}
	le.PutUint64(r[0x1F0:], uint64(launch))

	digest := sha512.Sum384(abi.SignedComponent(r))
	R, S, err := ecdsa.Sign(rand.Reader, h.key, digest[:])
	if err != nil {
		return nil, err
	}
	return r, abi.SetSignature(R, S, r)
}

func (h *Host) Attest(s attest.Session) (attest.Evidence, error) {
	var gpus []attest.GPUEvidence
	for _, g := range h.GPUs {
		e, err := g.Attest(s.GPUNonce())
		if err != nil {
			return attest.Evidence{}, err
		}
		gpus = append(gpus, e)
	}
	return h.AttestWith(s, gpus)
}

// AttestWith binds arbitrary GPU evidence into a report from this host.
func (h *Host) AttestWith(s attest.Session, gpus []attest.GPUEvidence) (attest.Evidence, error) {
	r, err := h.Report(s.ReportData(gpus))
	return attest.Evidence{Report: r, VCEK: h.vcek, GPUs: gpus}, err
}

type GPU struct {
	ID   string
	Mode string

	cert []byte
	key  *ecdsa.PrivateKey
}

func (f *Fleet) newGPU() (*GPU, error) {
	id := make([]byte, 8)
	rand.Read(id)
	g := &GPU{ID: "SIM-GPU-" + hex.EncodeToString(id), Mode: "on"}
	var err error
	if g.key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		return nil, err
	}
	cert, err := issue(f.gpuTemplate(g.ID), f.gpuCA, g.key.Public(), f.gpuSK)
	if err != nil {
		return nil, err
	}
	g.cert = cert.Raw
	return g, nil
}

func (g *GPU) Attest(nonce []byte) (attest.GPUEvidence, error) {
	claims, err := json.Marshal(attest.GPUClaims{DeviceID: g.ID, Nonce: nonce, CCMode: g.Mode})
	if err != nil {
		return attest.GPUEvidence{}, err
	}
	digest := sha512.Sum384(claims)
	sig, err := ecdsa.SignASN1(rand.Reader, g.key, digest[:])
	return attest.GPUEvidence{Claims: claims, Cert: g.cert, Sig: sig}, err
}
