package explore

import (
	"errors"
	"io"
	"sync"
)

var (
	errCrashed = errors.New("process has crashed")
	errIO      = errors.New("simulated I/O error")
)

// disk models one file whose writes survive a crash only once synced.
type disk struct {
	beforeWrite, beforeSync func()

	mu       sync.Mutex
	data     []byte // what the running process sees
	durable  []byte // what survives a crash
	epoch    int    // handles from earlier epochs belong to dead processes
	failSync bool   // the next sync fails
	stuck    bool   // after a failed sync, later ones succeed but persist nothing
}

type crashMode string

const (
	loseUnsynced crashMode = "unsynced data lost"
	tornWrite    crashMode = "unsynced data torn"
	keepUnsynced crashMode = "unsynced data kept"
)

func (d *disk) crash(m crashMode) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if extra := len(d.data) - len(d.durable); extra > 0 && !d.stuck {
		switch m {
		case tornWrite:
			d.durable = clone(d.data[:len(d.durable)+(extra+1)/2])
		case keepUnsynced:
			d.durable = clone(d.data)
		}
	}
	d.data = clone(d.durable)
	d.epoch++
	d.failSync, d.stuck = false, false
}

func (d *disk) open() *handle {
	d.mu.Lock()
	defer d.mu.Unlock()
	return &handle{d: d, epoch: d.epoch}
}

func (d *disk) snapshot() (data, durable []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return clone(d.data), clone(d.durable)
}

func (d *disk) failNextSync() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failSync = true
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

// handle implements ledger.File for one process.
type handle struct {
	d     *disk
	epoch int
	pos   int
}

// enter locks the disk. The caller unlocks it even on error.
func (h *handle) enter() error {
	h.d.mu.Lock()
	if h.epoch != h.d.epoch {
		return errCrashed
	}
	return nil
}

func (h *handle) Read(p []byte) (int, error) {
	err := h.enter()
	defer h.d.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if h.pos >= len(h.d.data) {
		return 0, io.EOF
	}
	n := copy(p, h.d.data[h.pos:])
	h.pos += n
	return n, nil
}

func (h *handle) Write(p []byte) (int, error) {
	h.d.beforeWrite()
	err := h.enter()
	defer h.d.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if end := h.pos + len(p); end > len(h.d.data) {
		h.d.data = append(h.d.data, make([]byte, end-len(h.d.data))...)
	}
	h.pos += copy(h.d.data[h.pos:], p)
	return len(p), nil
}

func (h *handle) Seek(off int64, whence int) (int64, error) {
	if whence != io.SeekStart {
		return 0, errors.New("unsupported seek")
	}
	h.pos = int(off)
	return off, nil
}

func (h *handle) Truncate(n int64) error {
	err := h.enter()
	defer h.d.mu.Unlock()
	if err == nil {
		h.d.data = h.d.data[:n]
	}
	return err
}

func (h *handle) Sync() error {
	h.d.beforeSync()
	err := h.enter()
	defer h.d.mu.Unlock()
	if err != nil {
		return err
	}
	if h.d.failSync {
		h.d.failSync, h.d.stuck = false, true
		return errIO
	}
	if !h.d.stuck {
		h.d.durable = clone(h.d.data)
	}
	return nil
}

func (h *handle) Close() error { return nil }
