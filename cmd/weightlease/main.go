// Command weightlease runs the WeightLease demo, attack lab and benchmarks.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/google/go-sev-guest/verify/testdata"

	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/container"
	"github.com/aks3090/weightlease/internal/explore"
	"github.com/aks3090/weightlease/internal/lab"
	"github.com/aks3090/weightlease/internal/policy"
)

const usage = `usage: weightlease <command>

  demo            seal a model, release it to an attested guest, then revoke it
  attacks [-md]   run every attack with its defense on, then off
  explore         inject crashes, delays, expiry and revocation at every step
  verify-report   verify a genuine AMD SEV-SNP report against AMD's root
  bench           measure sealing, tensor reads and key release

standalone services, on simulated hardware:

  init            create keys, config and a sealed model for a new deployment
  serve           run the broker or the custodian
  publish         send signed policy or inventory to both services
  revoke          sign and send a revocation
  guest           attest, obtain a lease and decrypt the model
`

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"demo": demo, "attacks": attacks, "verify-report": verifyReport, "bench": bench, "explore": exploreFaults,
		"init": initDeployment, "serve": serve, "publish": publish, "revoke": revoke, "guest": guest,
	}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func demo([]string) error {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "weightlease")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	w, err := lab.NewWorld(lab.Options{Dir: dir})
	if err != nil {
		return err
	}
	defer w.Close()

	step := func(format string, args ...any) { fmt.Printf(format+"\n", args...) }
	step("SIMULATED HARDWARE. Broker %s, custodian %s\n", w.Broker.Base, w.Custodian.Base)
	step("1. seal     %s: %d plaintext bytes, KEK split between platform and customer", lab.ModelID, len(w.Plain))

	g, err := w.Keeper(w.A).Acquire(ctx, lab.ModelID)
	if err != nil {
		return err
	}
	l := g.Lease()
	step("2. release  lease %.8s to chip %.8s with %d GPUs for %ds under policy v%d", l.ID, l.ChipID, len(l.GPUs), l.TTLSeconds, l.PolicyVersion)

	r, err := g.Open(bytes.NewReader(w.Sealed))
	if err != nil {
		return err
	}
	idx, err := container.ReadIndex(r, r.Header.PlainSize)
	if err != nil {
		return err
	}
	const tensor = "model.layers.2.weight"
	t, err := idx.Read(r, tensor)
	if err != nil {
		return err
	}
	step("3. read     %s: %d bytes decrypted, rest of the file untouched", tensor, len(t))

	_, err = w.Keeper(w.Stray).Acquire(ctx, lab.ModelID)
	if check.Of(err) == "" {
		return fmt.Errorf("stray chip was not denied: %v", err)
	}
	step("4. attack   validly signed report from a chip nobody enrolled\n            %v", err)

	if err := w.Publish(w.Owner, policy.KindRevocation, policy.Revocation{
		Kind: "model", Value: lab.ModelID, Reason: "license ended"}); err != nil {
		return err
	}
	if _, err := r.ReadAt(make([]byte, 16), 0); err != nil {
		return fmt.Errorf("lease ended early: %w", err)
	}
	err = g.Renew(ctx)
	if check.Of(err) != check.Revoked {
		return fmt.Errorf("renewal after revocation: %v", err)
	}
	step("5. revoke   the current lease still reads, but renewal fails\n            %v", err)

	w.Advance(lab.TTL)
	_, err = r.ReadAt(make([]byte, 16), 0)
	if check.Of(err) != check.LeaseExpiry {
		return fmt.Errorf("read after expiry: %v", err)
	}
	step("6. expire   clock +%s\n            %v", lab.TTL, err)

	_, head, err := w.BrokerLedger.Checkpoint()
	if err != nil {
		return err
	}
	step("7. audit    platform log: %d records, root %.16x\n            customer journal: %d records", head.Size, head.Hash[:], len(w.Journal.Records()))
	return nil
}

func attacks(args []string) error {
	fs := flag.NewFlagSet("attacks", flag.ExitOnError)
	md := fs.Bool("md", false, "print a Markdown table")
	fs.Parse(args)

	if *md {
		fmt.Print("| Attack | What the attacker does | Stopped by | Without that check |\n|---|---|---|---|\n")
	}
	bad := 0
	for _, a := range lab.Attacks() {
		r, err := lab.Execute(a)
		if err != nil {
			return err
		}
		if !r.OK() {
			bad++
		}
		outcome := func(err error) string {
			switch {
			case err == nil:
				return "attacker wins"
			case check.Of(err) != "":
				return "`" + string(check.Of(err)) + "`"
			}
			return "error: " + err.Error()
		}
		defended, ablated := outcome(r.Defended), "n/a"
		if a.Defense != "" {
			ablated = outcome(r.Ablated)
		}
		if *md {
			fmt.Printf("| %s | %s | %s | %s |\n", a.Name, a.Story, strings.Replace(defended, "attacker wins", "**nothing**", 1), ablated)
			continue
		}
		status := "ok  "
		if !r.OK() {
			status = "FAIL"
		}
		fmt.Printf("%s %-28s %s\n", status, a.Name, a.Story)
		if r.Defended != nil {
			fmt.Printf("     defended: %v\n", r.Defended)
		} else {
			fmt.Printf("     defended: attacker wins\n")
		}
		if a.Defense != "" {
			fmt.Printf("     without %s: %s\n", a.Defense, ablated)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d attacks did not behave as documented", bad)
	}
	return nil
}

func exploreFaults(args []string) error {
	fs := flag.NewFlagSet("explore", flag.ExitOnError)
	pairs := fs.Int("pairs", 0, "also try this many random pairs of events")
	seed := fs.Uint64("seed", 1, "chooses the pairs")
	fs.Parse(args)
	start := time.Now()
	rep, err := explore.Explore(explore.Options{Pairs: *pairs, Seed: *seed})
	if err != nil {
		return err
	}
	for w, n := range rep.Points {
		fmt.Printf("%-12s %d injection points\n", w, n)
	}
	for _, v := range rep.Violations {
		fmt.Println("VIOLATION", v)
	}
	fmt.Printf("%d runs in %s, %d violations\n", rep.Runs, time.Since(start).Round(100*time.Millisecond), len(rep.Violations))
	if len(rep.Violations) > 0 {
		return fmt.Errorf("guarantees were violated")
	}
	return nil
}

// verifyReport shows the CPU verifier working on real silicon's output.
func verifyReport([]string) error {
	v := &attest.Verifier{Now: func() time.Time { return time.Date(2022, 9, 24, 1, 0, 0, 0, time.UTC) }}
	c, err := v.VerifyCPU(testdata.AttestationBytes[:1184], testdata.VcekBytes)
	if err != nil {
		return err
	}
	fmt.Printf(`Signature chain verified to AMD's published Milan root (as of 2022-09-24).
Report source: github.com/google/go-sev-guest test fixture, captured from real hardware.

  product       %s
  chip          %.32s...
  measurement   %.32s...
  reported TCB  bootloader %d, tee %d, snp %d, microcode %d
  debug         %v
  VMPL          %d
`, c.Product, c.ChipID, c.Measurement, c.ReportedTCB.BlSpl, c.ReportedTCB.TeeSpl, c.ReportedTCB.SnpSpl, c.ReportedTCB.UcodeSpl, c.Debug, c.VMPL)

	bad := bytes.Clone(testdata.AttestationBytes[:1184])
	bad[0x90] ^= 1
	if _, err := v.VerifyCPU(bad, testdata.VcekBytes); check.Of(err) != check.ReportSig {
		return fmt.Errorf("a report with one flipped measurement bit was not rejected: %v", err)
	}
	fmt.Println("\nThe same report with one measurement bit flipped is rejected.")
	return nil
}
