package attest

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/go-sev-guest/verify/testdata"

	"github.com/aks3090/weightlease/internal/check"
)

// The fixture is a report from real AMD hardware, so this exercises the
// verifier against AMD's root rather than the simulator's.
func TestGenuineAMDReport(t *testing.T) {
	v := &Verifier{Now: func() time.Time { return time.Date(2022, 9, 24, 1, 0, 0, 0, time.UTC) }}
	report := testdata.AttestationBytes[:1184]
	if _, err := v.VerifyCPU(report, testdata.VcekBytes); err != nil {
		t.Fatal(err)
	}
	for name, offset := range map[string]int{"policy": 0x08, "report data": 0x50, "measurement": 0x90, "chip id": 0x1A0, "tcb": 0x180} {
		bad := bytes.Clone(report)
		bad[offset] ^= 1
		if _, err := v.VerifyCPU(bad, testdata.VcekBytes); check.Of(err) != check.ReportSig {
			t.Errorf("flipped %s bit: got %v, want %s denial", name, err, check.ReportSig)
		}
	}
}

func FuzzVerifyCPU(f *testing.F) {
	f.Add(testdata.AttestationBytes[:1184], testdata.VcekBytes)
	v := &Verifier{Now: func() time.Time { return time.Date(2022, 9, 24, 1, 0, 0, 0, time.UTC) }}
	f.Fuzz(func(t *testing.T, report, vcek []byte) {
		c, err := v.VerifyCPU(report, vcek)
		if err == nil && !bytes.Equal(report[:0x2A0], testdata.AttestationBytes[:0x2A0]) {
			t.Fatalf("accepted a report AMD did not sign: %+v", c)
		}
	})
}
