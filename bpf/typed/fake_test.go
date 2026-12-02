// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"bytes"
	"slices"
	"sync"
	"syscall"

	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

// fakeMap is an in-memory MapLike. It keeps its keys in insertion order,
// checks buffer sizes and update flags as the kernel does, and returns the
// core's *libbpf.Error. It is safe for concurrent use.
type fakeMap struct {
	mu         sync.Mutex
	name       string
	typ        libbpf.BpfMapType
	keySize    uint32
	valueSize  uint32
	maxEntries uint32
	// valueLen is the length a value buffer must have: valueSize, or the
	// per-CPU buffer for a per-CPU map.
	valueLen int
	order    [][]byte
	values   map[string][]byte
	lookups  int
	// lookupErr, when set, decides each Lookup's error before the store
	// is read.
	lookupErr func(key []byte) error
	// nextKeyErrs are returned by the next NextKey calls, first to last.
	nextKeyErrs []error
}

func newFakeMap(typ libbpf.BpfMapType, keySize, valueSize, maxEntries uint32) *fakeMap {
	return &fakeMap{
		name:       "fake",
		typ:        typ,
		keySize:    keySize,
		valueSize:  valueSize,
		maxEntries: maxEntries,
		valueLen:   int(valueSize),
		values:     make(map[string][]byte),
	}
}

// coreError returns the error a core map call returns for errno.
func coreError(op string, errno syscall.Errno) error {
	return &libbpf.Error{Op: op, Errno: errno}
}

func (f *fakeMap) Name() string            { return f.name }
func (f *fakeMap) Type() libbpf.BpfMapType { return f.typ }
func (f *fakeMap) KeySize() uint32         { return f.keySize }
func (f *fakeMap) ValueSize() uint32       { return f.valueSize }
func (f *fakeMap) MaxEntries() uint32      { return f.maxEntries }
func (f *fakeMap) sizesOK(key, value []byte) bool {
	return len(key) == int(f.keySize) && (value == nil || len(value) == f.valueLen)
}

func (f *fakeMap) Lookup(key, value []byte, _ uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if !f.sizesOK(key, value) {
		return coreError("bpf_map_lookup_elem", unix.EINVAL)
	}
	if f.lookupErr != nil {
		if err := f.lookupErr(key); err != nil {
			return err
		}
	}
	stored, ok := f.values[string(key)]
	if !ok {
		return coreError("bpf_map_lookup_elem", unix.ENOENT)
	}
	copy(value, stored)
	return nil
}

func (f *fakeMap) Update(key, value []byte, flags uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.sizesOK(key, value) {
		return coreError("bpf_map_update_elem", unix.EINVAL)
	}
	_, exists := f.values[string(key)]
	switch {
	case flags == libbpf.BPF_NOEXIST && exists:
		return coreError("bpf_map_update_elem", unix.EEXIST)
	case flags == libbpf.BPF_EXIST && !exists:
		return coreError("bpf_map_update_elem", unix.ENOENT)
	case !exists && len(f.order) == int(f.maxEntries):
		return coreError("bpf_map_update_elem", unix.E2BIG)
	}
	if !exists {
		f.order = append(f.order, bytes.Clone(key))
	}
	f.values[string(key)] = bytes.Clone(value)
	return nil
}

func (f *fakeMap) Delete(key []byte, _ uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.sizesOK(key, nil) {
		return coreError("bpf_map_delete_elem", unix.EINVAL)
	}
	if _, ok := f.values[string(key)]; !ok {
		return coreError("bpf_map_delete_elem", unix.ENOENT)
	}
	delete(f.values, string(key))
	f.order = slices.DeleteFunc(f.order, func(k []byte) bool { return bytes.Equal(k, key) })
	return nil
}

// NextKey walks the keys in insertion order. Like a kernel hash map, it
// starts again from the first key when curKey is not in the map.
func (f *fakeMap) NextKey(curKey, nextKey []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.nextKeyErrs) > 0 {
		err := f.nextKeyErrs[0]
		f.nextKeyErrs = f.nextKeyErrs[1:]
		return err
	}
	next := 0
	if len(curKey) > 0 {
		if i := slices.IndexFunc(f.order, func(k []byte) bool { return bytes.Equal(k, curKey) }); i >= 0 {
			next = i + 1
		}
	}
	if next >= len(f.order) {
		return coreError("bpf_map_get_next_key", unix.ENOENT)
	}
	copy(nextKey, f.order[next])
	return nil
}

// put stores raw bytes for a raw key, as a BPF program would.
func (f *fakeMap) put(key, value []byte) {
	if err := f.Update(key, value, libbpf.BPF_ANY); err != nil {
		panic(err)
	}
}

// lookupCount returns how many Lookup calls the map has served.
func (f *fakeMap) lookupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookups
}

// setLookupErr sets the hook that decides each Lookup's error.
func (f *fakeMap) setLookupErr(fn func(key []byte) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookupErr = fn
}
