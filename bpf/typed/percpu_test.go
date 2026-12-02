// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package typed

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

// cpuStat is 12 bytes, so each CPU's value sits at a 16-byte stride.
type cpuStat struct {
	Count uint64
	Last  uint32
}

// possibleCPUs returns the core's count of possible CPUs.
func possibleCPUs(t *testing.T) int {
	t.Helper()
	n, err := libbpf.LibbpfNumPossibleCpus()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// newStatMap returns a per-CPU hash fake for uint32 keys and cpuStat values
// and the typed PerCPUMap over it.
func newStatMap(t *testing.T) (*fakeMap, *PerCPUMap[uint32, cpuStat]) {
	t.Helper()
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_PERCPU_HASH, 4, 12, 4)
	fake.valueLen = possibleCPUs(t) * 16
	m, err := NewPerCPUMap[uint32, cpuStat](fake)
	if err != nil {
		t.Fatalf("NewPerCPUMap: %v", err)
	}
	return fake, m
}

// statsFor returns one distinct value per CPU.
func statsFor(cpus int) []cpuStat {
	stats := make([]cpuStat, cpus)
	for i := range stats {
		stats[i] = cpuStat{Count: uint64(100 + i), Last: uint32(i)}
	}
	return stats
}

func TestPerCPUMapRoundTrip(t *testing.T) {
	fake, m := newStatMap(t)
	cpus := possibleCPUs(t)
	if m.PossibleCPUs() != cpus {
		t.Fatalf("PossibleCPUs = %d, want %d", m.PossibleCPUs(), cpus)
	}
	want := statsFor(cpus)
	if err := m.Update(7, want, libbpf.BPF_ANY); err != nil {
		t.Fatalf("Update: %v", err)
	}

	// Each CPU's 12 bytes start at a multiple of 16; the gap is zero.
	raw := fake.values[string(native(uint32(7)))]
	for cpu, s := range want {
		slot := raw[cpu*16 : (cpu+1)*16]
		if wantSlot := append(native(s.Count, s.Last), 0, 0, 0, 0); !bytes.Equal(slot, wantSlot) {
			t.Fatalf("CPU %d slot = % x, want % x", cpu, slot, wantSlot)
		}
	}

	got, err := m.Lookup(7)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Lookup = %v, %v; want %v", got, err, want)
	}
	into := make([]cpuStat, cpus)
	if err := m.LookupInto(7, into); err != nil || !slices.Equal(into, want) {
		t.Fatalf("LookupInto = %v, %v; want %v", into, err, want)
	}
	if keys, err := m.Keys(); err != nil || !slices.Equal(keys, []uint32{7}) {
		t.Fatalf("Keys = %v, %v; want [7]", keys, err)
	}
	if err := m.Delete(7, 0); err != nil {
		t.Fatal(err)
	}
	_, err = m.Lookup(7)
	wantErrno(t, "Lookup of a deleted key", err, unix.ENOENT)
}

func TestPerCPUMapChecksValueCount(t *testing.T) {
	fake, m := newStatMap(t)
	cpus := possibleCPUs(t)
	for _, err := range []error{
		m.Update(1, statsFor(cpus+1), libbpf.BPF_ANY),
		m.Update(1, nil, libbpf.BPF_ANY),
		m.LookupInto(1, make([]cpuStat, cpus-1)),
	} {
		if !errors.Is(err, ErrPossibleCPUs) {
			t.Errorf("err = %v, want ErrPossibleCPUs", err)
		}
	}
	for _, flag := range []uint64{libbpf.BPF_F_CPU, libbpf.BPF_F_ALL_CPUS} {
		if err := m.Update(1, statsFor(cpus), flag); err == nil {
			t.Errorf("Update with flag %d succeeded", flag)
		}
	}
	if len(fake.values) != 0 || fake.lookupCount() != 0 {
		t.Fatalf("the map was touched: %d values, %d lookups", len(fake.values), fake.lookupCount())
	}
}

func TestNewPerCPUMapRefuses(t *testing.T) {
	for typ, want := range map[libbpf.BpfMapType]error{
		libbpf.BPF_MAP_TYPE_HASH:    ErrNotPerCPU,
		libbpf.BPF_MAP_TYPE_ARRAY:   ErrNotPerCPU,
		libbpf.BPF_MAP_TYPE_RINGBUF: ErrMapType,
	} {
		if _, err := NewPerCPUMap[uint32, cpuStat](newFakeMap(typ, 4, 12, 1)); !errors.Is(err, want) {
			t.Errorf("NewPerCPUMap of type %d: err = %v, want %v", typ, err, want)
		}
	}
	fake := newFakeMap(libbpf.BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 1)
	if _, err := NewPerCPUMap[uint32, cpuStat](fake); !errors.Is(err, ErrLayout) {
		t.Errorf("NewPerCPUMap with a 16-byte value: err = %v, want ErrLayout", err)
	}
}
