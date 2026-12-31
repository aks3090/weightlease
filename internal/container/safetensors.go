package container

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

type Tensor struct {
	DType   string   `json:"dtype"`
	Shape   []int64  `json:"shape"`
	Offsets [2]int64 `json:"data_offsets"`
}

// Index is a parsed safetensors header.
type Index struct {
	Tensors map[string]Tensor
	base    int64
}

const maxIndex = 100 << 20 // the limit used by the reference implementation

// ReadIndex parses the safetensors header of a file of the given size.
func ReadIndex(r io.ReaderAt, size int64) (*Index, error) {
	var pre [8]byte
	if n, err := r.ReadAt(pre[:], 0); n != len(pre) {
		return nil, fmt.Errorf("read safetensors length: %w", err)
	}
	n := binary.LittleEndian.Uint64(pre[:])
	if n > maxIndex || int64(n) > size-8 {
		return nil, errors.New("safetensors header length out of range")
	}
	j := make([]byte, n)
	if m, err := r.ReadAt(j, 8); m != len(j) {
		return nil, fmt.Errorf("read safetensors header: %w", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(j, &raw); err != nil {
		return nil, err
	}
	idx := &Index{Tensors: map[string]Tensor{}, base: 8 + int64(n)}
	for name, b := range raw {
		if name == "__metadata__" {
			continue
		}
		var t Tensor
		if err := json.Unmarshal(b, &t); err != nil {
			return nil, fmt.Errorf("tensor %q: %w", name, err)
		}
		if t.Offsets[0] < 0 || t.Offsets[1] < t.Offsets[0] || t.Offsets[1] > size-idx.base {
			return nil, fmt.Errorf("tensor %q has invalid offsets", name)
		}
		idx.Tensors[name] = t
	}
	return idx, nil
}

// Read returns one tensor's bytes, decrypting only the chunks that hold it.
func (x *Index) Read(r io.ReaderAt, name string) ([]byte, error) {
	t, ok := x.Tensors[name]
	if !ok {
		return nil, fmt.Errorf("no tensor %q", name)
	}
	b := make([]byte, t.Offsets[1]-t.Offsets[0])
	if n, err := r.ReadAt(b, x.base+t.Offsets[0]); n != len(b) {
		return nil, err
	}
	return b, nil
}

// EncodeSafetensors builds a file of one-dimensional F32 tensors.
func EncodeSafetensors(names []string, data [][]byte) ([]byte, error) {
	idx := map[string]Tensor{}
	var off int64
	for i, n := range names {
		end := off + int64(len(data[i]))
		idx[n] = Tensor{DType: "F32", Shape: []int64{int64(len(data[i])) / 4}, Offsets: [2]int64{off, end}}
		off = end
	}
	j, err := json.Marshal(idx)
	if err != nil {
		return nil, err
	}
	out := binary.LittleEndian.AppendUint64(nil, uint64(len(j)))
	out = append(out, j...)
	for _, d := range data {
		out = append(out, d...)
	}
	return out, nil
}
