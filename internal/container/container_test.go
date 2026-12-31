package container

import (
	"bytes"
	"io"
	mrand "math/rand/v2"
	"testing"

	"github.com/aks3090/weightlease/internal/check"
)

var testKEK = bytes.Repeat([]byte{7}, 32)

func seal(t testing.TB, plain []byte) []byte {
	t.Helper()
	var out Buffer
	if err := Seal(&out, bytes.NewReader(plain), int64(len(plain)), "m", "k1", testKEK, minChunk, 4); err != nil {
		t.Fatal(err)
	}
	return out.B
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + i>>8)
	}
	return b
}

func TestRandomAccessMatchesPlaintext(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(1, 2))
	for _, size := range []int{0, 1, minChunk - 1, minChunk, minChunk + 1, 5*minChunk + 17} {
		plain := pattern(size)
		r, err := Open(bytes.NewReader(seal(t, plain)), testKEK)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		ref := bytes.NewReader(plain)
		for range 200 {
			off, n := rng.Int64N(int64(size)+2), 1+rng.IntN(2*minChunk)
			got, want := make([]byte, n), make([]byte, n)
			gn, gerr := r.ReadAt(got, off)
			wn, werr := ref.ReadAt(want, off)
			if gn != wn || gerr != werr || !bytes.Equal(got[:gn], want[:wn]) {
				t.Fatalf("size %d ReadAt(%d, %d) = %d, %v; want %d, %v", size, n, off, gn, gerr, wn, werr)
			}
		}
	}
}

func TestTamperingIsDetected(t *testing.T) {
	plain := pattern(3 * minChunk)
	sealed := seal(t, plain)
	read := func(b, kek []byte) error {
		r, err := Open(bytes.NewReader(b), kek)
		if err != nil {
			return err
		}
		return r.DecryptTo(&Buffer{B: make([]byte, len(plain))}, 1)
	}
	if err := read(sealed, testKEK); err != nil {
		t.Fatal(err)
	}
	if read(sealed, bytes.Repeat([]byte{8}, 32)) == nil {
		t.Error("opened with the wrong KEK")
	}
	if read(sealed[:len(sealed)-minChunk-tagSize], testKEK) == nil {
		t.Error("accepted a file missing its last chunk")
	}
	shorter := bytes.Replace(sealed, []byte(`"plain_size":12288`), []byte(`"plain_size":08192`), 1)
	if bytes.Equal(shorter, sealed) || read(shorter, testKEK) == nil {
		t.Error("accepted an edited plain_size")
	}
	shorter = bytes.Replace(sealed, []byte(`"plain_size":12288`), []byte(`"plain_size":8192 `), 1)
	if bytes.Equal(shorter, sealed) || read(shorter, testKEK) == nil {
		t.Error("accepted a header that hides the last chunk")
	}
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)-1] ^= 1
	if err := read(flipped, testKEK); check.Of(err) != check.ChunkPosition {
		t.Errorf("flipped ciphertext bit: %v", err)
	}
}

func TestChunkFromAnotherFileIsRejected(t *testing.T) {
	a, b := seal(t, pattern(2*minChunk)), seal(t, pattern(2*minChunk))
	copy(a[len(a)-minChunk-tagSize:], b[len(b)-minChunk-tagSize:])
	r, err := Open(bytes.NewReader(a), testKEK)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadAt(make([]byte, 1), minChunk); check.Of(err) != check.ChunkPosition {
		t.Fatalf("got %v", err)
	}
}

func TestRewrapKeepsBodyAndRetiresOldKEK(t *testing.T) {
	plain := pattern(3*minChunk + 5)
	sealed := seal(t, plain)
	newKEK := bytes.Repeat([]byte{9}, 32)
	head, body, err := Rewrap(bytes.NewReader(sealed), testKEK, newKEK, "k2")
	if err != nil {
		t.Fatal(err)
	}
	rotated := append(head, sealed[body:]...)
	if _, err := Open(bytes.NewReader(rotated), testKEK); err == nil {
		t.Error("old KEK still opens the rotated file")
	}
	r, err := Open(bytes.NewReader(rotated), newKEK)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.NewSectionReader(r, 0, r.Header.PlainSize))
	if err != nil || !bytes.Equal(got, plain) || r.Header.KeyID != "k2" {
		t.Fatalf("rotated file does not match: key %s, err %v", r.Header.KeyID, err)
	}
}

func FuzzOpen(f *testing.F) {
	plain := pattern(2*minChunk + 9)
	f.Add(seal(f, plain))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Open(bytes.NewReader(b), testKEK)
		if err != nil {
			return
		}
		got := make([]byte, 64)
		if n, err := r.ReadAt(got, 0); err == nil && !bytes.Equal(got[:n], plain[:n]) {
			t.Fatal("forged plaintext was accepted")
		}
	})
}

func FuzzReadIndex(f *testing.F) {
	st, err := EncodeSafetensors([]string{"a", "b"}, [][]byte{pattern(16), pattern(8)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(st)
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		idx, err := ReadIndex(r, int64(len(b)))
		if err != nil {
			return
		}
		for name := range idx.Tensors {
			if _, err := idx.Read(r, name); err != nil {
				t.Fatalf("index admitted unreadable tensor %q: %v", name, err)
			}
		}
	})
}
