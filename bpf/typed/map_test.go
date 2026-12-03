// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"slices"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

// flowKey and flowValue are a 6-byte key and a 16-byte value with a fixed
// and a volatile part.
type flowKey struct {
	Addr net.IP `bpf:"type=ip4"`
	Port uint16 `bpf:"endian=be"`
}

type flowValue struct {
	Proto   uint8
	_       [3]byte
	Packets uint32 `bpf:"volatile"`
	Bytes   uint64 `bpf:"volatile"`
}

// newFlowMap returns a hash fake sized for flowKey and flowValue and the
// typed Map over it.
func newFlowMap(t *testing.T) (*fakeMap, *Map[flowKey, flowValue]) {
	t.Helper()
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 6, 16, 8)
	m, err := NewMap[flowKey, flowValue](fake)
	if err != nil {
		t.Fatalf("NewMap: %v", err)
	}
	return fake, m
}

// wantErrno fails the test unless err is the core *libbpf.Error with errno.
func wantErrno(t *testing.T, what string, err error, errno unix.Errno) {
	t.Helper()
	var core *libbpf.Error
	if !errors.As(err, &core) || !errors.Is(err, errno) {
		t.Fatalf("%s: err = %v, want the core error with %v", what, err, errno)
	}
}

func TestNewMapChecksSizes(t *testing.T) {
	for _, tc := range []struct {
		name               string
		keySize, valueSize uint32
		role               string
		expected, actual   int
	}{
		{"key", 8, 16, "key", 8, 6},
		{"value", 6, 24, "value", 24, 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, tc.keySize, tc.valueSize, 8)
			_, err := NewMap[flowKey, flowValue](fake)
			var layout *LayoutError
			if !errors.As(err, &layout) || !errors.Is(err, ErrLayout) {
				t.Fatalf("err = %v, want a *LayoutError", err)
			}
			want := LayoutError{Map: "fake", Role: tc.role, Type: layout.Type, Expected: tc.expected, Actual: tc.actual}
			if *layout != want {
				t.Fatalf("LayoutError = %+v, want %+v", *layout, want)
			}
		})
	}
}

func TestNewMapRefusesMapTypes(t *testing.T) {
	for typ, want := range map[libbpf.BpfMapType]error{
		libbpf.BPF_MAP_TYPE_UNSPEC:                ErrMapType,
		libbpf.BPF_MAP_TYPE_RINGBUF:               ErrMapType,
		libbpf.BPF_MAP_TYPE_USER_RINGBUF:          ErrMapType,
		libbpf.BPF_MAP_TYPE_PERF_EVENT_ARRAY:      ErrMapType,
		libbpf.BPF_MAP_TYPE_ARENA:                 ErrMapType,
		libbpf.BPF_MAP_TYPE_STRUCT_OPS:            ErrMapType,
		libbpf.BPF_MAP_TYPE_QUEUE:                 ErrMapType,
		libbpf.BPF_MAP_TYPE_STACK:                 ErrMapType,
		libbpf.BPF_MAP_TYPE_BLOOM_FILTER:          ErrMapType,
		libbpf.BPF_MAP_TYPE_PERCPU_HASH:           ErrPerCPU,
		libbpf.BPF_MAP_TYPE_PERCPU_ARRAY:          ErrPerCPU,
		libbpf.BPF_MAP_TYPE_LRU_PERCPU_HASH:       ErrPerCPU,
		libbpf.BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE: ErrPerCPU,
	} {
		fake := newFakeMap(typ, 4, 4, 1)
		if _, err := NewMap[uint32, uint32](fake); !errors.Is(err, want) {
			t.Errorf("NewMap of type %d: err = %v, want %v", typ, err, want)
		}
	}
	if _, err := NewMap[uint32, uint32](nil); err == nil {
		t.Error("NewMap(nil) succeeded")
	}
	// A nil *bpf.Map reports type 0, as one of a closed Object does.
	if _, err := NewMap[uint32, uint32]((*bpf.Map)(nil)); !errors.Is(err, ErrMapType) {
		t.Errorf("NewMap of a nil *bpf.Map: err = %v, want ErrMapType", err)
	}
	if _, err := NewMap[uint32, int](newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 8, 1)); !errors.As(err, new(*TypeError)) {
		t.Errorf("NewMap with an int value: err = %v, want a *TypeError", err)
	}
}

func TestMapRoundTrip(t *testing.T) {
	fake, m := newFlowMap(t)
	k := flowKey{Addr: net.IP{192, 0, 2, 1}, Port: 443}
	v := flowValue{Proto: 6, Packets: 3, Bytes: 1500}
	if err := m.Update(k, v, libbpf.BPF_NOEXIST); err != nil {
		t.Fatalf("Update: %v", err)
	}

	// The map holds the packed bytes: port in network order, explicit pad.
	rawKey := []byte{192, 0, 2, 1, 0x01, 0xbb}
	rawValue := append([]byte{6, 0, 0, 0}, native(uint32(3), uint64(1500))...)
	if got := fake.values[string(rawKey)]; !bytes.Equal(got, rawValue) {
		t.Fatalf("stored value = % x, want % x", got, rawValue)
	}

	got, err := m.Lookup(k)
	if err != nil || got != v {
		t.Fatalf("Lookup = %+v, %v; want %+v", got, err, v)
	}
	wantErrno(t, "Update NOEXIST of an existing key", m.Update(k, v, libbpf.BPF_NOEXIST), unix.EEXIST)

	if err := m.Delete(k, 0); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err = m.Lookup(k)
	wantErrno(t, "Lookup of a deleted key", err, unix.ENOENT)
	wantErrno(t, "Delete of a deleted key", m.Delete(k, 0), unix.ENOENT)
}

func TestMapLookupIntoKeepsValueOnError(t *testing.T) {
	_, m := newFlowMap(t)
	v := flowValue{Proto: 17, Packets: 1}
	wantErrno(t, "LookupInto", m.LookupInto(flowKey{Addr: net.IP{1, 2, 3, 4}}, &v), unix.ENOENT)
	if v != (flowValue{Proto: 17, Packets: 1}) {
		t.Fatalf("LookupInto changed the value on an error: %+v", v)
	}
}

// failingValue has a fixed 8-byte wire form whose decode always fails.
type failingValue struct{ N uint64 }

func (*failingValue) BPFSize() int { return 8 }

func (v *failingValue) MarshalBPF(dst []byte) error {
	binary.NativeEndian.PutUint64(dst, v.N)
	return nil
}

func (*failingValue) UnmarshalBPF([]byte) error { return errors.New("decode refused") }

func TestMapLookupIntoLeavesValueOnDecodeError(t *testing.T) {
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 8, 4)
	m, err := NewMap[uint32, failingValue](fake)
	if err != nil {
		t.Fatal(err)
	}
	fake.put(native(uint32(1)), native(uint64(7)))
	v := failingValue{N: 42}
	if err := m.LookupInto(1, &v); err == nil {
		t.Fatal("LookupInto with a failing decode succeeded")
	}
	if v.N != 42 {
		t.Fatalf("LookupInto changed the value on a decode error: %+v", v)
	}
}

func TestMapLookupVolatileInto(t *testing.T) {
	fake, m := newFlowMap(t)
	k := flowKey{Addr: net.IP{192, 0, 2, 1}, Port: 53}
	fake.put([]byte{192, 0, 2, 1, 0, 53}, append([]byte{17, 0, 0, 0}, native(uint32(9), uint64(900))...))

	v := flowValue{Proto: 6, Packets: 1, Bytes: 1}
	if err := m.LookupVolatileInto(k, &v); err != nil {
		t.Fatal(err)
	}
	if want := (flowValue{Proto: 6, Packets: 9, Bytes: 900}); v != want {
		t.Fatalf("LookupVolatileInto = %+v, want %+v", v, want)
	}
	wantErrno(t, "LookupVolatileInto of a missing key", m.LookupVolatileInto(flowKey{Addr: net.IP{1, 1, 1, 1}}, &v), unix.ENOENT)
}

func TestMapEncodeErrorLeavesMap(t *testing.T) {
	fake, m := newFlowMap(t)
	bad := flowKey{Addr: net.ParseIP("2001:db8::1")}
	if err := m.Update(bad, flowValue{}, 0); err == nil {
		t.Fatal("Update with an IPv6 key in an ip4 field succeeded")
	}
	if _, err := m.Lookup(bad); err == nil {
		t.Fatal("Lookup with an IPv6 key succeeded")
	}
	if err := m.Delete(bad, 0); err == nil {
		t.Fatal("Delete with an IPv6 key succeeded")
	}
	if len(fake.values) != 0 || fake.lookupCount() != 0 {
		t.Fatalf("the map was touched: %d values, %d lookups", len(fake.values), fake.lookupCount())
	}
}

func TestMapKeys(t *testing.T) {
	fake, m := newFlowMap(t)
	keys, err := m.Keys()
	if err != nil || len(keys) != 0 {
		t.Fatalf("Keys of an empty map = %v, %v", keys, err)
	}

	want := []flowKey{
		{Addr: net.IP{10, 0, 0, 1}, Port: 1},
		{Addr: net.IP{10, 0, 0, 2}, Port: 2},
		{Addr: net.IP{10, 0, 0, 3}, Port: 3},
	}
	for _, k := range want {
		if err := m.Update(k, flowValue{}, 0); err != nil {
			t.Fatal(err)
		}
	}
	// Two interrupted calls are retried with the same key.
	fake.nextKeyErrs = []error{coreError("bpf_map_get_next_key", unix.EINTR), coreError("bpf_map_get_next_key", unix.EINTR)}
	if keys, err = m.Keys(); err != nil || !reflect.DeepEqual(keys, want) {
		t.Fatalf("Keys = %v, %v; want %v", keys, err, want)
	}

	fake.nextKeyErrs = []error{coreError("bpf_map_get_next_key", unix.EPERM)}
	_, err = m.Keys()
	wantErrno(t, "Keys", err, unix.EPERM)
}

// restartingMap is a map changed during every walk: NextKey always returns
// the first key again.
type restartingMap struct{ *fakeMap }

func (r restartingMap) NextKey(_, nextKey []byte) error {
	return r.fakeMap.NextKey(nil, nextKey)
}

func TestMapKeysStopsOnAChangingMap(t *testing.T) {
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_HASH, 4, 4, 2)
	fake.put(native(uint32(1)), native(uint32(1)))
	m, err := NewMap[uint32, uint32](restartingMap{fake})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Keys(); !errors.Is(err, ErrMapChanged) {
		t.Fatalf("Keys = %v, want ErrMapChanged", err)
	}
}

func TestMapAccessors(t *testing.T) {
	_, m := newFlowMap(t)
	got := []any{m.Name(), m.Type(), m.KeySize(), m.ValueSize(), m.MaxEntries()}
	want := []any{"fake", libbpf.BPF_MAP_TYPE_HASH, uint32(6), uint32(16), uint32(8)}
	if !slices.Equal(got, want) {
		t.Fatalf("accessors = %v, want %v", got, want)
	}
}
