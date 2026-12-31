package lab

import "testing"

// BenchmarkAcquire is one full release, including the client and the simulated
// hardware's signatures.
func BenchmarkAcquire(b *testing.B) {
	w, err := NewWorld(Options{Dir: b.TempDir()})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	k := w.Keeper(w.A)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := k.Acquire(ctx, ModelID); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
