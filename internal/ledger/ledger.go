// Package ledger is an append-only, RFC 6962-style Merkle log that doubles as
// a write-ahead journal: services rebuild their state by replaying it.
package ledger

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const origin = "weightlease.log/v1"

type Head struct {
	Size int64
	Hash tlog.Hash
}

// File is the storage a ledger needs. *os.File implements it.
type File interface {
	io.ReadWriteSeeker
	Truncate(size int64) error
	Sync() error
	Close() error
}

type Ledger struct {
	signer note.Signer
	file   File // nil for an in-memory ledger

	mu      sync.RWMutex
	records [][]byte
	hashes  []tlog.Hash
	failed  error

	syncMu sync.Mutex
	synced int64
}

// Open loads or creates a ledger. An empty path keeps it in memory.
func Open(path string, signer note.Signer) (*Ledger, error) {
	if path == "" {
		return &Ledger{signer: signer}, nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	return OpenFile(f, signer)
}

// OpenFile loads a ledger from f, which it closes on error.
func OpenFile(f File, signer note.Signer) (*Ledger, error) {
	l := &Ledger{signer: signer, file: f}
	if err := l.load(); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

func (l *Ledger) load() error {
	r := bufio.NewReader(l.file)
	var end int64
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			// An unterminated tail is a write that crashed before Sync
			// returned, so nothing was ever released on the strength of it.
			if len(line) > 0 {
				if err := l.file.Truncate(end); err != nil {
					return err
				}
			}
			break
		}
		if err != nil {
			return err
		}
		end += int64(len(line))
		if err := l.index(bytes.TrimSuffix(line, []byte("\n"))); err != nil {
			return err
		}
	}
	l.synced = int64(len(l.records))
	_, err := l.file.Seek(end, io.SeekStart)
	return err
}

func (l *Ledger) index(rec []byte) error {
	hs, err := tlog.StoredHashes(int64(len(l.records)), rec, tlog.HashReaderFunc(l.read))
	if err != nil {
		return err
	}
	l.records = append(l.records, rec)
	l.hashes = append(l.hashes, hs...)
	return nil
}

func (l *Ledger) read(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		if x < 0 || x >= int64(len(l.hashes)) {
			return nil, fmt.Errorf("hash %d out of range", x)
		}
		out[i] = l.hashes[x]
	}
	return out, nil
}

// Write fixes a record's position. It is not durable until Sync returns.
func (l *Ledger) Write(rec []byte) (int64, error) {
	if bytes.IndexByte(rec, '\n') >= 0 {
		return 0, errors.New("ledger record contains a newline")
	}
	rec = bytes.Clone(rec)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed != nil {
		return 0, l.failed
	}
	if l.file != nil {
		if _, err := l.file.Write(append(bytes.Clone(rec), '\n')); err != nil {
			l.failed = fmt.Errorf("ledger is read-only after a failed write: %w", err)
			return 0, l.failed
		}
	}
	if err := l.index(rec); err != nil {
		l.failed = err
		return 0, err
	}
	return int64(len(l.records)) - 1, nil
}

// Sync makes record idx durable. Concurrent callers share one fsync: whoever
// holds syncMu flushes everything written so far, and the rest find it done.
// A failed fsync is permanent, because the kernel may have dropped the pages.
func (l *Ledger) Sync(idx int64) error {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	if l.synced > idx {
		return nil
	}
	l.mu.RLock()
	n, failed := int64(len(l.records)), l.failed
	l.mu.RUnlock()
	if failed != nil {
		return failed
	}
	if l.file != nil {
		if err := l.file.Sync(); err != nil {
			err = fmt.Errorf("ledger is read-only after a failed sync: %w", err)
			l.mu.Lock()
			l.failed = err
			l.mu.Unlock()
			return err
		}
	}
	l.synced = n
	return nil
}

// SyncAll makes every record written so far durable. Unlike Sync, it also fails
// if any earlier write failed.
func (l *Ledger) SyncAll() error {
	l.mu.RLock()
	n, failed := int64(len(l.records)), l.failed
	l.mu.RUnlock()
	if failed != nil {
		return failed
	}
	return l.Sync(n - 1)
}

// Err reports the failure that made the ledger read-only, if any.
func (l *Ledger) Err() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.failed
}

func (l *Ledger) Close() error {
	if l.file == nil {
		return nil
	}
	return l.file.Close()
}

// Records returns every record written so far. Callers must not modify them.
func (l *Ledger) Records() [][]byte {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.records[:len(l.records):len(l.records)]
}

// Checkpoint returns a signed head covering only durable records.
func (l *Ledger) Checkpoint() ([]byte, Head, error) {
	l.syncMu.Lock()
	h := Head{Size: l.synced}
	l.syncMu.Unlock()
	var err error
	l.mu.RLock()
	h.Hash, err = tlog.TreeHash(h.Size, tlog.HashReaderFunc(l.read))
	l.mu.RUnlock()
	if err != nil {
		return nil, Head{}, err
	}
	text := fmt.Sprintf("%s\n%d\n%s\n", origin, h.Size, base64.StdEncoding.EncodeToString(h.Hash[:]))
	msg, err := note.Sign(&note.Note{Text: text}, l.signer)
	return msg, h, err
}

func (l *Ledger) Inclusion(idx, size int64) (tlog.RecordProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return tlog.ProveRecord(size, idx, tlog.HashReaderFunc(l.read))
}

func (l *Ledger) Consistency(old, size int64) (tlog.TreeProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if old < 1 || size < old || size > int64(len(l.records)) {
		return nil, fmt.Errorf("invalid consistency range %d..%d", old, size)
	}
	return tlog.ProveTree(size, old, tlog.HashReaderFunc(l.read))
}

// ParseCheckpoint verifies a checkpoint's signature and returns its head.
func ParseCheckpoint(msg []byte, v note.Verifier) (Head, error) {
	n, err := note.Open(msg, note.VerifierList(v))
	if err != nil {
		return Head{}, err
	}
	lines := strings.Split(n.Text, "\n")
	if len(lines) != 4 || lines[0] != origin || lines[3] != "" {
		return Head{}, errors.New("malformed checkpoint")
	}
	var h Head
	h.Size, err = strconv.ParseInt(lines[1], 10, 64)
	if err != nil || h.Size < 0 {
		return Head{}, errors.New("malformed checkpoint size")
	}
	h.Hash, err = tlog.ParseHash(lines[2])
	return h, err
}
