package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aks3090/weightlease/internal/container"
	"github.com/aks3090/weightlease/internal/lab"
)

func bench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	mib := fs.Int64("mib", 1024, "plaintext size in MiB")
	secs := fs.Int("seconds", 5, "duration of each release load test")
	fs.Parse(args)

	fmt.Printf("%s/%s, %d logical CPUs, %s\n\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version())
	if err := benchContainer(*mib << 20); err != nil {
		return err
	}
	return benchRelease(time.Duration(*secs) * time.Second)
}

func quantile(d []time.Duration, q float64) time.Duration {
	return d[min(len(d)-1, int(float64(len(d))*q))]
}

func benchContainer(size int64) error {
	plain := make([]byte, size)
	rand.Read(plain)
	kek := make([]byte, 32)
	rand.Read(kek)
	src := bytes.NewReader(plain)
	out := &container.Buffer{B: make([]byte, size)}
	gibps := func(d time.Duration) float64 { return float64(size) / (1 << 30) / d.Seconds() }

	fmt.Printf("Container, %d MiB in memory, AES-256-GCM\n", size>>20)
	fmt.Printf("  %-8s %-8s %12s %12s %16s\n", "chunk", "workers", "seal GiB/s", "open GiB/s", "mean 4KiB read")
	sealed := &container.Buffer{B: make([]byte, size+size/100+(1<<20))}
	clear(sealed.B) // fault the pages in, so the first run is not charged for it
	clear(out.B)
	for _, chunk := range []int64{64 << 10, 1 << 20, 16 << 20} {
		for _, workers := range []int{1, runtime.NumCPU()} {
			t := time.Now()
			if err := container.Seal(sealed, src, size, "bench", "k", kek, chunk, workers); err != nil {
				return err
			}
			seal := time.Since(t)
			r, err := container.Open(sealed, kek)
			if err != nil {
				return err
			}
			t = time.Now()
			if err := r.DecryptTo(out, workers); err != nil {
				return err
			}
			open := time.Since(t)
			if !bytes.Equal(out.B, plain) {
				return errors.New("round trip mismatch")
			}
			const reads = 500
			p := make([]byte, 4<<10)
			t = time.Now()
			for i := range int64(reads) {
				if _, err := r.ReadAt(p, (i*7919*4096)%(size-4096)); err != nil {
					return err
				}
			}
			fmt.Printf("  %-8s %-8d %12.1f %12.1f %16s\n", fmt.Sprintf("%dKiB", chunk>>10), workers, gibps(seal), gibps(open),
				(time.Since(t) / reads).Round(time.Microsecond))
		}
	}
	return nil
}

func benchRelease(dur time.Duration) error {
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

	fmt.Printf("\nFull key release over loopback HTTP: challenge, attest (1 CPU + 2 GPUs), verify twice,\ntwo fsynced ledgers, hybrid KEM. Client, simulated hardware and both services share this machine.\n")
	fmt.Printf("  %-12s %10s %10s %10s %10s\n", "concurrency", "leases/s", "p50", "p99", "errors")
	for _, conc := range []int{1, 8, 32, 128} {
		var (
			mu   sync.Mutex
			lat  []time.Duration
			errs atomic.Int64
			wg   sync.WaitGroup
		)
		k := w.Keeper(w.A)
		start := time.Now()
		for range conc {
			wg.Go(func() {
				var mine []time.Duration
				for time.Since(start) < dur {
					t := time.Now()
					if _, err := k.Acquire(context.Background(), lab.ModelID); err != nil {
						errs.Add(1)
						continue
					}
					mine = append(mine, time.Since(t))
				}
				mu.Lock()
				lat = append(lat, mine...)
				mu.Unlock()
			})
		}
		wg.Wait()
		elapsed := time.Since(start)
		if len(lat) == 0 {
			return errors.New("no release succeeded")
		}
		slices.Sort(lat)
		fmt.Printf("  %-12d %10.0f %10s %10s %10d\n", conc, float64(len(lat))/elapsed.Seconds(),
			quantile(lat, .5).Round(100*time.Microsecond), quantile(lat, .99).Round(100*time.Microsecond), errs.Load())
	}
	return nil
}
