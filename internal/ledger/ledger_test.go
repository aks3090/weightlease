package ledger

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func key(t *testing.T) (note.Signer, note.Verifier) {
	t.Helper()
	sk, vk, err := note.GenerateKey(rand.Reader, "test")
	if err != nil {
		t.Fatal(err)
	}
	s, err := note.NewSigner(sk)
	if err != nil {
		t.Fatal(err)
	}
	v, err := note.NewVerifier(vk)
	if err != nil {
		t.Fatal(err)
	}
	return s, v
}

func add(t *testing.T, l *Ledger, rec string) int64 {
	t.Helper()
	i, err := l.Write([]byte(rec))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Sync(i); err != nil {
		t.Fatal(err)
	}
	return i
}

func TestRestartExtendsTheSameLog(t *testing.T) {
	s, v := key(t)
	path := filepath.Join(t.TempDir(), "log")
	l, err := Open(path, s)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		add(t, l, fmt.Sprint("r", i))
	}
	_, before, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	l.Close()

	// A crash can leave a partial record that was never acknowledged.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"torn`)
	f.Close()

	l, err = Open(path, s)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	idx := add(t, l, "after")
	if idx != 5 {
		t.Fatalf("next record landed at %d, want 5", idx)
	}
	msg, _, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	after, err := ParseCheckpoint(msg, v)
	if err != nil {
		t.Fatal(err)
	}
	p, err := l.Consistency(before.Size, after.Size)
	if err != nil {
		t.Fatal(err)
	}
	if err := tlog.CheckTree(p, after.Size, after.Hash, before.Size, before.Hash); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentWritersGetDurableProvableRecords(t *testing.T) {
	s, v := key(t)
	l, err := Open(filepath.Join(t.TempDir(), "log"), s)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			rec := []byte(fmt.Sprint("r", i))
			idx, err := l.Write(rec)
			if err == nil {
				err = l.Sync(idx)
			}
			if err != nil {
				t.Error(err)
				return
			}
			msg, _, err := l.Checkpoint()
			if err != nil {
				t.Error(err)
				return
			}
			h, err := ParseCheckpoint(msg, v)
			if err != nil || h.Size <= idx {
				t.Errorf("checkpoint size %d does not cover synced record %d (%v)", h.Size, idx, err)
				return
			}
			p, err := l.Inclusion(idx, h.Size)
			if err != nil {
				t.Error(err)
				return
			}
			if err := tlog.CheckRecord(p, h.Size, h.Hash, idx, tlog.RecordHash(rec)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestFailedWritePoisonsTheLedger(t *testing.T) {
	s, _ := key(t)
	l, err := Open(filepath.Join(t.TempDir(), "log"), s)
	if err != nil {
		t.Fatal(err)
	}
	i, err := l.Write([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	l.file.Close()
	if l.Sync(i) == nil {
		t.Fatal("sync reported success on a closed file")
	}
	if _, err := l.Write([]byte("b")); err == nil {
		t.Fatal("ledger accepted a write after a failed sync")
	}
}
