// Package container implements the sealed-weights file format.
//
// Layout: magic, header length (uint32 LE), JSON header, then fixed-size
// AES-256-GCM chunks. Fixed-size chunks give random access, so one tensor can
// be decrypted without touching the rest of a multi-gigabyte file.
package container

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	"github.com/aks3090/weightlease/internal/check"
)

const (
	magic     = "WLSEAL01"
	tagSize   = 16
	maxHeader = 64 << 10

	DefaultChunk = 1 << 20
	minChunk     = 4 << 10
	maxChunk     = 64 << 20
)

type Header struct {
	ModelID   string `json:"model_id"`
	KeyID     string `json:"key_id"`
	FileID    []byte `json:"file_id"`
	ChunkSize int64  `json:"chunk_size"`
	PlainSize int64  `json:"plain_size"`
	WrapNonce []byte `json:"wrap_nonce"`
	Wrapped   []byte `json:"wrapped_dek"`
}

// aad authenticates every header field that is not itself wrap output, so
// changing any of them (including PlainSize, to truncate) fails the unwrap.
func (h *Header) aad() []byte {
	b := []byte("weightlease/dek-wrap/v1")
	for _, f := range [][]byte{[]byte(h.ModelID), []byte(h.KeyID), h.FileID} {
		b = binary.BigEndian.AppendUint64(b, uint64(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(h.ChunkSize))
	return binary.BigEndian.AppendUint64(b, uint64(h.PlainSize))
}

func (h *Header) validate() error {
	if h.ChunkSize < minChunk || h.ChunkSize > maxChunk || h.PlainSize < 0 || h.PlainSize > 1<<50 ||
		len(h.FileID) != 32 || len(h.WrapNonce) != 12 {
		return errors.New("invalid container header")
	}
	return nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (h *Header) wrap(kek, dek []byte) error {
	g, err := newGCM(kek)
	if err != nil {
		return err
	}
	h.WrapNonce = make([]byte, 12)
	rand.Read(h.WrapNonce)
	h.Wrapped = g.Seal(nil, h.WrapNonce, dek, h.aad())
	return nil
}

func (h *Header) unwrap(kek []byte) ([]byte, error) {
	g, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	dek, err := g.Open(nil, h.WrapNonce, h.Wrapped, h.aad())
	if err != nil {
		return nil, errors.New("cannot unwrap data key: wrong key or modified header")
	}
	return dek, nil
}

// chunkAEAD derives a per-file key. Each key encrypts one file exactly once,
// which is what makes counter nonces safe.
func (h *Header) chunkAEAD(dek []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, dek, h.FileID, "weightlease/chunks/v1", 32)
	if err != nil {
		return nil, err
	}
	return newGCM(k)
}

func chunkNonce(i int64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], uint64(i))
	return n
}

func (h *Header) chunks() int64 { return (h.PlainSize + h.ChunkSize - 1) / h.ChunkSize }

func (h *Header) encode() ([]byte, error) {
	j, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	b := binary.LittleEndian.AppendUint32([]byte(magic), uint32(len(j)))
	return append(b, j...), nil
}

// parallel runs f(i) for i in [0,n), giving each worker a reusable buffer, and
// returns the first error.
func parallel(n int64, workers int, bufSize int64, f func(i int64, buf []byte) error) error {
	if workers < 1 {
		workers = runtime.GOMAXPROCS(0)
	}
	var (
		mu    sync.Mutex
		next  int64
		first error
		wg    sync.WaitGroup
	)
	for range min(int64(workers), n) {
		wg.Go(func() {
			buf := make([]byte, bufSize)
			for {
				mu.Lock()
				i := next
				next++
				stop := i >= n || first != nil
				mu.Unlock()
				if stop {
					return
				}
				if err := f(i, buf); err != nil {
					mu.Lock()
					if first == nil {
						first = err
					}
					mu.Unlock()
					return
				}
			}
		})
	}
	wg.Wait()
	return first
}

// Seal encrypts size bytes of src into dst under a fresh data key.
func Seal(dst io.WriterAt, src io.ReaderAt, size int64, modelID, keyID string, kek []byte, chunk int64, workers int) error {
	h := &Header{ModelID: modelID, KeyID: keyID, FileID: make([]byte, 32), ChunkSize: chunk, PlainSize: size}
	rand.Read(h.FileID)
	dek := make([]byte, 32)
	rand.Read(dek)
	if err := h.wrap(kek, dek); err != nil {
		return err
	}
	if err := h.validate(); err != nil {
		return err
	}
	g, err := h.chunkAEAD(dek)
	if err != nil {
		return err
	}
	head, err := h.encode()
	if err != nil {
		return err
	}
	if _, err := dst.WriteAt(head, 0); err != nil {
		return err
	}
	base := int64(len(head))
	return parallel(h.chunks(), workers, chunk+tagSize, func(i int64, buf []byte) error {
		n := min(chunk, size-i*chunk)
		if m, err := src.ReadAt(buf[:n], i*chunk); int64(m) != n {
			return fmt.Errorf("read plaintext chunk %d: %w", i, err)
		}
		ct := g.Seal(buf[:0], chunkNonce(i), buf[:n], h.FileID)
		_, err := dst.WriteAt(ct, base+i*(chunk+tagSize))
		return err
	})
}

func readHeader(r io.ReaderAt) (*Header, int64, error) {
	pre := make([]byte, len(magic)+4)
	if n, err := r.ReadAt(pre, 0); n != len(pre) {
		return nil, 0, fmt.Errorf("read container prefix: %w", err)
	}
	if string(pre[:len(magic)]) != magic {
		return nil, 0, errors.New("not a WeightLease container")
	}
	n := int64(binary.LittleEndian.Uint32(pre[len(magic):]))
	if n > maxHeader {
		return nil, 0, errors.New("container header too large")
	}
	j := make([]byte, n)
	if m, err := r.ReadAt(j, int64(len(pre))); int64(m) != n {
		return nil, 0, fmt.Errorf("read container header: %w", err)
	}
	var h Header
	if err := json.Unmarshal(j, &h); err != nil {
		return nil, 0, err
	}
	return &h, int64(len(pre)) + n, h.validate()
}

// Reader is a random-access view of the plaintext. It is safe for concurrent use.
type Reader struct {
	Header *Header
	Skip   check.Set
	// Guard, if set, must succeed both before a chunk is read and after it is
	// decrypted. Storage may be hostile and stall a read for any length of time.
	Guard func() error

	r    io.ReaderAt
	base int64
	aead cipher.AEAD
}

func Open(r io.ReaderAt, kek []byte) (*Reader, error) {
	h, base, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	dek, err := h.unwrap(kek)
	if err != nil {
		return nil, err
	}
	g, err := h.chunkAEAD(dek)
	if err != nil {
		return nil, err
	}
	return &Reader{Header: h, r: r, base: base, aead: g}, nil
}

// chunk decrypts chunk i in place into buf, which must hold ChunkSize+tagSize.
func (r *Reader) chunk(i int64, buf []byte) ([]byte, error) {
	if r.Guard == nil {
		return r.decrypt(i, buf)
	}
	if err := r.Guard(); err != nil {
		return nil, err
	}
	pt, err := r.decrypt(i, buf)
	if err != nil {
		return nil, err
	}
	if err := r.Guard(); err != nil {
		clear(pt)
		return nil, err
	}
	return pt, nil
}

func (r *Reader) decrypt(i int64, buf []byte) ([]byte, error) {
	cs := r.Header.ChunkSize
	buf = buf[:min(cs, r.Header.PlainSize-i*cs)+tagSize]
	if m, err := r.r.ReadAt(buf, r.base+i*(cs+tagSize)); m != len(buf) {
		return nil, fmt.Errorf("read chunk %d: %w", i, err)
	}
	if r.Skip[check.ChunkPosition] {
		return r.openAnyPosition(buf)
	}
	pt, err := r.aead.Open(buf[:0], chunkNonce(i), buf, r.Header.FileID)
	if err != nil {
		return nil, check.Deny(check.ChunkPosition, "chunk %d was modified or moved", i)
	}
	return pt, nil
}

// openAnyPosition models a format whose chunks do not commit to their index.
func (r *Reader) openAnyPosition(ct []byte) ([]byte, error) {
	for i := range r.Header.chunks() {
		if pt, err := r.aead.Open(nil, chunkNonce(i), ct, r.Header.FileID); err == nil {
			return pt, nil
		}
	}
	return nil, errors.New("chunk authentication failed")
}

func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	buf := make([]byte, r.Header.ChunkSize+tagSize)
	dst, total := p, 0
	for len(p) > 0 {
		if off >= r.Header.PlainSize {
			return total, io.EOF
		}
		i := off / r.Header.ChunkSize
		pt, err := r.chunk(i, buf)
		if err != nil {
			clear(dst[:total])
			return 0, err
		}
		n := copy(p, pt[off-i*r.Header.ChunkSize:])
		p, off, total = p[n:], off+int64(n), total+n
	}
	return total, nil
}

// DecryptTo streams the whole plaintext to w using parallel workers.
func (r *Reader) DecryptTo(w io.WriterAt, workers int) error {
	return parallel(r.Header.chunks(), workers, r.Header.ChunkSize+tagSize, func(i int64, buf []byte) error {
		pt, err := r.chunk(i, buf)
		if err != nil {
			return err
		}
		_, err = w.WriteAt(pt, i*r.Header.ChunkSize)
		return err
	})
}

// Rewrap returns a new header that moves the file to a different KEK, and the
// offset where the untouched body begins in r. Rotation therefore needs no
// payload cryptography. It does not help against someone who already has the
// data key.
func Rewrap(r io.ReaderAt, oldKEK, newKEK []byte, newKeyID string) (head []byte, body int64, err error) {
	h, body, err := readHeader(r)
	if err != nil {
		return nil, 0, err
	}
	dek, err := h.unwrap(oldKEK)
	if err != nil {
		return nil, 0, err
	}
	h.KeyID = newKeyID
	if err := h.wrap(newKEK, dek); err != nil {
		return nil, 0, err
	}
	head, err = h.encode()
	return head, body, err
}

// Buffer is a growable in-memory file for concurrent, disjoint writes.
type Buffer struct {
	mu sync.RWMutex
	B  []byte
}

func (b *Buffer) WriteAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	b.mu.RLock()
	if end <= int64(len(b.B)) {
		defer b.mu.RUnlock()
		return copy(b.B[off:], p), nil
	}
	b.mu.RUnlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if grow := end - int64(len(b.B)); grow > 0 {
		b.B = append(b.B, make([]byte, grow)...)
	}
	return copy(b.B[off:], p), nil
}

func (b *Buffer) ReadAt(p []byte, off int64) (int, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return bytes.NewReader(b.B).ReadAt(p, off)
}
