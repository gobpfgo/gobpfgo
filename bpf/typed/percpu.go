// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"fmt"

	"github.com/gobpfgo/gobpfgo/libbpf"
)

// PerCPUMap is a per-CPU BPF map with typed keys and values: each element
// holds one V for every possible CPU, offline CPUs included.
//
// A lookup returns the values in CPU order, one per possible CPU, and an
// update takes one value per possible CPU. The kernel lays each CPU's value
// out at a stride of the value size rounded up to 8 bytes; PerCPUMap packs
// and unpacks that buffer. Ownership and concurrency are those of Map.
type PerCPUMap[K, V any] struct {
	m      MapLike
	key    *Codec[K]
	value  *Codec[V]
	cpus   int
	stride int
}

// NewPerCPUMap returns a typed view of the per-CPU map m:
// BPF_MAP_TYPE_PERCPU_HASH, PERCPU_ARRAY, LRU_PERCPU_HASH or
// PERCPU_CGROUP_STORAGE. It checks the codecs of K and V against the map's
// key and value sizes, as NewMap does, and reads the number of possible CPUs
// once. Any other map type is refused with an error wrapping ErrNotPerCPU,
// or ErrMapType for a type without a key and value; a failure to read the
// possible CPUs is the core error.
func NewPerCPUMap[K, V any](m MapLike) (*PerCPUMap[K, V], error) {
	if err := checkMapType(m, true); err != nil {
		return nil, err
	}
	key, value, err := newCodecs[K, V](m)
	if err != nil {
		return nil, err
	}
	cpus, err := libbpf.LibbpfNumPossibleCpus()
	if err != nil {
		return nil, err
	}
	return &PerCPUMap[K, V]{m: m, key: key, value: value, cpus: cpus, stride: (value.Size() + 7) &^ 7}, nil
}

// PossibleCPUs returns the number of values a lookup returns and an update
// takes.
func (m *PerCPUMap[K, V]) PossibleCPUs() int { return m.cpus }

// Lookup returns the values stored for k, one per possible CPU, in CPU
// order. Map errors are returned as the map returns them.
func (m *PerCPUMap[K, V]) Lookup(k K) ([]V, error) {
	values := make([]V, m.cpus)
	if err := m.LookupInto(k, values); err != nil {
		return nil, err
	}
	return values, nil
}

// LookupInto decodes the values stored for k into v, which must have
// PossibleCPUs elements; otherwise it returns an error wrapping
// ErrPossibleCPUs before reading the map.
func (m *PerCPUMap[K, V]) LookupInto(k K, v []V) error {
	if err := m.checkCPUs(len(v)); err != nil {
		return err
	}
	key, err := encode(m.key, &k)
	if err != nil {
		return err
	}
	buf := make([]byte, m.cpus*m.stride)
	if err := m.m.Lookup(key, buf, 0); err != nil {
		return err
	}
	for cpu := range v {
		if err := m.value.Unmarshal(m.slot(buf, cpu), &v[cpu]); err != nil {
			return err
		}
	}
	return nil
}

// Update stores v for k, v[i] for CPU i. v must have PossibleCPUs elements;
// otherwise it returns an error wrapping ErrPossibleCPUs. flags is
// libbpf.BPF_ANY, BPF_NOEXIST or BPF_EXIST; libbpf.BPF_F_CPU and
// BPF_F_ALL_CPUS, which take one value for a single CPU or for all, are
// refused, since this type always writes one value per CPU.
func (m *PerCPUMap[K, V]) Update(k K, v []V, flags uint64) error {
	if flags&(libbpf.BPF_F_CPU|libbpf.BPF_F_ALL_CPUS) != 0 {
		return fmt.Errorf("typed: map %q: PerCPUMap writes every CPU's value; BPF_F_CPU and BPF_F_ALL_CPUS need bpf.Map", m.m.Name())
	}
	if err := m.checkCPUs(len(v)); err != nil {
		return err
	}
	key, err := encode(m.key, &k)
	if err != nil {
		return err
	}
	buf := make([]byte, m.cpus*m.stride)
	for cpu := range v {
		if err := m.value.Marshal(m.slot(buf, cpu), &v[cpu]); err != nil {
			return err
		}
	}
	return m.m.Update(key, buf, flags)
}

// Delete removes k. A missing key is the core error with ENOENT.
func (m *PerCPUMap[K, V]) Delete(k K, flags uint64) error {
	key, err := encode(m.key, &k)
	if err != nil {
		return err
	}
	return m.m.Delete(key, flags)
}

// Keys returns the map's keys, as Map.Keys does.
func (m *PerCPUMap[K, V]) Keys() ([]K, error) {
	return walkKeys(m.m, m.key)
}

// Name returns the map's name.
func (m *PerCPUMap[K, V]) Name() string { return m.m.Name() }

// Type returns the map's type.
func (m *PerCPUMap[K, V]) Type() libbpf.BpfMapType { return m.m.Type() }

// KeySize returns the key size in bytes, the encoded size of K.
func (m *PerCPUMap[K, V]) KeySize() uint32 { return m.m.KeySize() }

// ValueSize returns one CPU's value size in bytes, the encoded size of V.
func (m *PerCPUMap[K, V]) ValueSize() uint32 { return m.m.ValueSize() }

// MaxEntries returns the maximum number of entries.
func (m *PerCPUMap[K, V]) MaxEntries() uint32 { return m.m.MaxEntries() }

// slot returns CPU cpu's value bytes in a per-CPU buffer.
func (m *PerCPUMap[K, V]) slot(buf []byte, cpu int) []byte {
	start := cpu * m.stride
	return buf[start : start+m.value.Size()]
}

// checkCPUs refuses a slice that is not one value per possible CPU.
func (m *PerCPUMap[K, V]) checkCPUs(n int) error {
	if n != m.cpus {
		return fmt.Errorf("typed: map %q: %d values for %d possible CPUs: %w", m.m.Name(), n, m.cpus, ErrPossibleCPUs)
	}
	return nil
}
