// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"errors"
	"fmt"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

// MapLike is the part of a map the typed maps use. *bpf.Map implements it.
// Lookup, Update, Delete and NextKey take and fill byte slices of the map's
// key and value sizes, as the bpf.Map methods do.
type MapLike interface {
	Name() string
	Type() libbpf.BpfMapType
	KeySize() uint32
	ValueSize() uint32
	MaxEntries() uint32
	Lookup(key, value []byte, flags uint64) error
	Update(key, value []byte, flags uint64) error
	Delete(key []byte, flags uint64) error
	NextKey(curKey, nextKey []byte) error
}

var _ MapLike = (*bpf.Map)(nil)

// unkeyedMapTypes are the map types without a key and value to type, by
// name for the error.
var unkeyedMapTypes = map[libbpf.BpfMapType]string{
	libbpf.BPF_MAP_TYPE_UNSPEC:           "BPF_MAP_TYPE_UNSPEC",
	libbpf.BPF_MAP_TYPE_PERF_EVENT_ARRAY: "BPF_MAP_TYPE_PERF_EVENT_ARRAY",
	libbpf.BPF_MAP_TYPE_QUEUE:            "BPF_MAP_TYPE_QUEUE",
	libbpf.BPF_MAP_TYPE_STACK:            "BPF_MAP_TYPE_STACK",
	libbpf.BPF_MAP_TYPE_STRUCT_OPS:       "BPF_MAP_TYPE_STRUCT_OPS",
	libbpf.BPF_MAP_TYPE_RINGBUF:          "BPF_MAP_TYPE_RINGBUF",
	libbpf.BPF_MAP_TYPE_BLOOM_FILTER:     "BPF_MAP_TYPE_BLOOM_FILTER",
	libbpf.BPF_MAP_TYPE_USER_RINGBUF:     "BPF_MAP_TYPE_USER_RINGBUF",
	libbpf.BPF_MAP_TYPE_ARENA:            "BPF_MAP_TYPE_ARENA",
}

// perCPUMapTypes are the map types whose elements hold one value per
// possible CPU, by name for the error.
var perCPUMapTypes = map[libbpf.BpfMapType]string{
	libbpf.BPF_MAP_TYPE_PERCPU_HASH:           "BPF_MAP_TYPE_PERCPU_HASH",
	libbpf.BPF_MAP_TYPE_PERCPU_ARRAY:          "BPF_MAP_TYPE_PERCPU_ARRAY",
	libbpf.BPF_MAP_TYPE_LRU_PERCPU_HASH:       "BPF_MAP_TYPE_LRU_PERCPU_HASH",
	libbpf.BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE: "BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE",
}

// Map is a BPF map with typed keys and values.
//
// Each call encodes the key and value with their Codec, makes one call on
// the underlying map and decodes the result. Map adds no state and no
// locking: every call encodes into buffers it allocates, so the element
// operations, Lookup, LookupInto, LookupVolatileInto, Update, Delete and
// Keys, may run concurrently with each other while the Object is loaded, and
// nothing else may run then, as bpf.Map describes. The map stays owned by its
// Object; Map owns nothing and needs no Close.
type Map[K, V any] struct {
	m     MapLike
	key   *Codec[K]
	value *Codec[V]
}

// NewMap returns a typed view of m. It builds the codecs of K and V and
// checks their sizes against m.KeySize() and m.ValueSize() before any map
// access.
//
// It returns a *TypeError when K or V has no encoding, a *LayoutError when
// a size differs, an error wrapping ErrPerCPU for a per-CPU map, which
// needs NewPerCPUMap, and one wrapping ErrMapType for a map type without a
// key and value: ring buffers, perf event arrays, arenas, struct_ops,
// queues, stacks and bloom filters. A nil *bpf.Map, or one whose Object is
// closed, reports type 0 and is refused with ErrMapType.
func NewMap[K, V any](m MapLike) (*Map[K, V], error) {
	if err := checkMapType(m, false); err != nil {
		return nil, err
	}
	key, value, err := newCodecs[K, V](m)
	if err != nil {
		return nil, err
	}
	return &Map[K, V]{m: m, key: key, value: value}, nil
}

// Lookup returns the value stored for k, decoded into a new V. A missing key
// is the core error with ENOENT; map errors are returned as the map returns
// them, a *libbpf.Error or bpf.ErrClosed.
func (m *Map[K, V]) Lookup(k K) (V, error) {
	var v V
	raw, err := m.lookupRaw(k)
	if err != nil {
		return v, err
	}
	if err := m.value.Unmarshal(raw, &v); err != nil {
		var zero V
		return zero, err
	}
	return v, nil
}

// LookupInto decodes the value stored for k into *v, overwriting every field
// but padding. On an error *v is left as it was.
func (m *Map[K, V]) LookupInto(k K, v *V) error {
	raw, err := m.lookupRaw(k)
	if err != nil {
		return err
	}
	if err := m.value.check(len(raw), v); err != nil {
		return err
	}
	var decoded V
	if err := m.value.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	*v = decoded
	return nil
}

// LookupVolatileInto reads the value stored for k and decodes only its
// fields tagged volatile into *v, keeping the others. It refreshes the
// changing part of a value read earlier with Lookup. On an error *v is left
// as it was.
func (m *Map[K, V]) LookupVolatileInto(k K, v *V) error {
	raw, err := m.lookupRaw(k)
	if err != nil {
		return err
	}
	if err := m.value.check(len(raw), v); err != nil {
		return err
	}
	decoded := *v
	if err := m.value.DecodeVolatile(raw, &decoded); err != nil {
		return err
	}
	*v = decoded
	return nil
}

// Update stores v for k. flags is libbpf.BPF_ANY, BPF_NOEXIST or BPF_EXIST,
// possibly with other BPF_F_* bits. An encode error is returned before the
// map is touched.
func (m *Map[K, V]) Update(k K, v V, flags uint64) error {
	key, err := encode(m.key, &k)
	if err != nil {
		return err
	}
	value, err := encode(m.value, &v)
	if err != nil {
		return err
	}
	return m.m.Update(key, value, flags)
}

// Delete removes k. A missing key is the core error with ENOENT.
func (m *Map[K, V]) Delete(k K, flags uint64) error {
	key, err := encode(m.key, &k)
	if err != nil {
		return err
	}
	return m.m.Delete(key, flags)
}

// Keys returns the map's keys in the order the kernel walks them. It reads
// the map one key at a time, so a map that changes during the walk can give
// a key twice or miss one; when the walk returns more keys than MaxEntries,
// Keys stops with an error wrapping ErrMapChanged. A map type whose keys
// cannot be walked returns the core error, such as EOPNOTSUPP.
func (m *Map[K, V]) Keys() ([]K, error) {
	return walkKeys(m.m, m.key)
}

// Name returns the map's name.
func (m *Map[K, V]) Name() string { return m.m.Name() }

// Type returns the map's type.
func (m *Map[K, V]) Type() libbpf.BpfMapType { return m.m.Type() }

// KeySize returns the key size in bytes, the encoded size of K.
func (m *Map[K, V]) KeySize() uint32 { return m.m.KeySize() }

// ValueSize returns the value size in bytes, the encoded size of V.
func (m *Map[K, V]) ValueSize() uint32 { return m.m.ValueSize() }

// MaxEntries returns the maximum number of entries.
func (m *Map[K, V]) MaxEntries() uint32 { return m.m.MaxEntries() }

// lookupRaw reads the raw value of k.
func (m *Map[K, V]) lookupRaw(k K) ([]byte, error) {
	key, err := encode(m.key, &k)
	if err != nil {
		return nil, err
	}
	value := make([]byte, m.value.Size())
	if err := m.m.Lookup(key, value, 0); err != nil {
		return nil, err
	}
	return value, nil
}

// checkMapType refuses a map without a key and value, and a per-CPU map
// when perCPU is false or any other map when it is true.
func checkMapType(m MapLike, perCPU bool) error {
	if m == nil {
		return errors.New("typed: nil map")
	}
	t := m.Type()
	if name, ok := unkeyedMapTypes[t]; ok {
		return fmt.Errorf("typed: map %q is %s: %w", m.Name(), name, ErrMapType)
	}
	name, isPerCPU := perCPUMapTypes[t]
	switch {
	case isPerCPU && !perCPU:
		return fmt.Errorf("typed: map %q is %s: %w", m.Name(), name, ErrPerCPU)
	case !isPerCPU && perCPU:
		return fmt.Errorf("typed: map %q has type %d: %w", m.Name(), t, ErrNotPerCPU)
	}
	return nil
}

// newCodecs builds the codecs of K and V and checks them against the sizes
// of m.
func newCodecs[K, V any](m MapLike) (*Codec[K], *Codec[V], error) {
	key, err := NewCodec[K]()
	if err != nil {
		return nil, nil, err
	}
	value, err := NewCodec[V]()
	if err != nil {
		return nil, nil, err
	}
	if want := int(m.KeySize()); key.Size() != want {
		return nil, nil, &LayoutError{Map: m.Name(), Role: "key", Type: key.typ, Expected: want, Actual: key.Size()}
	}
	if want := int(m.ValueSize()); value.Size() != want {
		return nil, nil, &LayoutError{Map: m.Name(), Role: "value", Type: value.typ, Expected: want, Actual: value.Size()}
	}
	return key, value, nil
}

// encode returns the bytes of *v.
func encode[T any](c *Codec[T], v *T) ([]byte, error) {
	b := make([]byte, c.Size())
	if err := c.Marshal(b, v); err != nil {
		return nil, err
	}
	return b, nil
}

// walkKeys returns the keys of m, decoded with key. It follows NextKey from
// the first key until ENOENT, retries EINTR, and stops with ErrMapChanged
// when the walk returns more keys than the map holds.
func walkKeys[K any](m MapLike, key *Codec[K]) ([]K, error) {
	limit := int(m.MaxEntries())
	var keys []K
	var cur []byte
	next := make([]byte, key.Size())
	for {
		err := nextKey(m, cur, next)
		if errors.Is(err, unix.ENOENT) {
			return keys, nil
		}
		if err != nil {
			return nil, err
		}
		if limit > 0 && len(keys) == limit {
			return nil, fmt.Errorf("typed: map %q returned more than %d keys: %w", m.Name(), limit, ErrMapChanged)
		}
		var k K
		if err := key.Unmarshal(next, &k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
		cur = append(cur[:0], next...)
	}
}

// nextKey calls m.NextKey until it returns something other than EINTR.
func nextKey(m MapLike, cur, next []byte) error {
	for {
		if err := m.NextKey(cur, next); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
