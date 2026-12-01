// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import (
	"encoding/binary"
	"errors"
	"sync"
	"syscall"
	"testing"
)

// intEncSigned is BTF_INT_SIGNED, the signed integer encoding.
const intEncSigned = 1

// namedInt is a signed integer type of a test spec.
type namedInt struct {
	name string
	size uint32
}

// parseInts returns a parsed spec of an integer for each of ints, in
// order, and then a pointer to void, as split BTF on top of base when base
// is not nil, so its pointer size is not known until PointerSize guesses
// it.
func parseInts(t *testing.T, base *Spec, ints ...namedInt) *Spec {
	t.Helper()

	var strOff uint32
	if base != nil {
		strOff = uint32(len(base.Strings))
	}
	types := []Type{{Kind: KindVoid}}
	strs := []byte{0}
	for _, i := range ints {
		types = append(types, Type{
			Kind:       KindInt,
			NameOff:    strOff + uint32(len(strs)),
			SizeOrType: i.size,
			Int:        &Int{Encoding: intEncSigned<<24 | i.size*8},
		})
		strs = append(append(strs, i.name...), 0)
	}
	types = append(types, Type{Kind: KindPtr})

	if base == nil {
		return buildSpec(t, types, string(strs))
	}
	built, err := NewSpec(binary.LittleEndian, types, strs)
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	spec, err := ParseSplit(built.Raw(), binary.LittleEndian, base)
	if err != nil {
		t.Fatalf("ParseSplit: %v", err)
	}
	return spec
}

// checkPointerSize checks spec's PointerSize, and that its last type, a
// pointer, has the size and alignment of PointerSizeOrHost: want, or
// HostPointerSize when want is 0.
func checkPointerSize(t *testing.T, spec *Spec, want int) {
	t.Helper()

	if got := spec.PointerSize(); got != want {
		t.Errorf("PointerSize = %d, want %d", got, want)
	}
	if want == 0 {
		want = HostPointerSize
	}
	ptr := spec.TypeCnt() - 1
	size, err := spec.SizeOf(ptr)
	if err != nil || size != uint32(want) {
		t.Errorf("pointer size = %d, %v; want %d", size, err, want)
	}
	if align, err := spec.AlignOf(ptr); err != nil || align != want {
		t.Errorf("pointer alignment = %d, %v; want %d", align, err, want)
	}
}

// TestPointerSizeGuess checks the pointer size of parsed BTF, which libbpf's
// determine_ptr_size guesses: the size of the first integer of 4 or 8
// bytes named as one of C's spellings of long or unsigned long, and none,
// with the host's size for SizeOf and AlignOf, without one.
func TestPointerSizeGuess(t *testing.T) {
	type guessCase struct {
		name string
		ints []namedInt
		want int
	}
	tests := []guessCase{
		{"4-byte long", []namedInt{{"int", 4}, {"long", 4}}, 4},
		{"8-byte unsigned long", []namedInt{{"unsigned long int", 8}}, 8},
		{"first long wins", []namedInt{{"long int", 4}, {"unsigned long", 8}}, 4},
		{"other sizes skipped", []namedInt{{"long", 2}, {"long", 16}, {"int long unsigned", 8}}, 8},
		{"no long", []namedInt{{"int", 4}, {"long long", 8}, {"long_t", 8}}, 0},
		{"no integer", nil, 0},
	}
	for _, alias := range longAliases {
		tests = append(tests, guessCase{alias, []namedInt{{alias, 4}}, 4})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkPointerSize(t, parseInts(t, nil, tt.ints...), tt.want)
		})
	}
}

// TestPointerSizeSplit checks that split BTF takes its base's pointer size
// when the base has one, set or guessed, and otherwise guesses from the
// base's types first, then its own.
func TestPointerSizeSplit(t *testing.T) {
	set := parseInts(t, nil, namedInt{"long", 8})
	if err := set.SetPointerSize(4); err != nil {
		t.Fatalf("SetPointerSize: %v", err)
	}
	checkPointerSize(t, parseInts(t, set, namedInt{"long", 8}), 4)

	unguessed := parseInts(t, nil, namedInt{"long", 8})
	checkPointerSize(t, parseInts(t, unguessed, namedInt{"long", 4}), 8)

	none := parseInts(t, nil, namedInt{"int", 4})
	checkPointerSize(t, none, 0)
	checkPointerSize(t, parseInts(t, none, namedInt{"long", 4}), 4)
}

// TestSetPointerSize checks that only 4 and 8 can be set, that a set size
// replaces a guess and that built specs and copies have a size from the
// start.
func TestSetPointerSize(t *testing.T) {
	spec := parseInts(t, nil, namedInt{"long", 8})
	checkPointerSize(t, spec, 8)
	for _, size := range []int{0, 2, 16} {
		if err := spec.SetPointerSize(size); !errors.Is(err, syscall.EINVAL) {
			t.Errorf("SetPointerSize(%d) = %v, want EINVAL", size, err)
		}
	}
	checkPointerSize(t, spec, 8)
	if err := spec.SetPointerSize(4); err != nil {
		t.Fatalf("SetPointerSize(4): %v", err)
	}
	checkPointerSize(t, spec, 4)

	if got := NewEmpty(binary.LittleEndian).PointerSize(); got != HostPointerSize {
		t.Errorf("NewEmpty pointer size = %d, want %d", got, HostPointerSize)
	}
	built, err := NewSpec(binary.LittleEndian, []Type{{Kind: KindVoid}, intType("long", 4, intEncSigned)}, []byte("\x00long\x00"))
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	if got := built.PointerSize(); got != HostPointerSize {
		t.Errorf("NewSpec pointer size = %d, want %d", got, HostPointerSize)
	}
	if got := spec.Copy().PointerSize(); got != 4 {
		t.Errorf("Copy pointer size = %d, want 4", got)
	}
}

// TestPointerSizeKept checks that the guess is made once and kept, as
// libbpf keeps it, a guess of none included: an int renamed long after the
// first call does not change it, and one renamed before the first call is
// what the guess finds.
func TestPointerSizeKept(t *testing.T) {
	rename := func(spec *Spec) {
		t.Helper()
		if err := spec.SetNameOff(1, uint32(len("\x00int\x00"))); err != nil {
			t.Fatalf("SetNameOff: %v", err)
		}
	}
	types := []Type{{Kind: KindVoid}, intType("int", 4, intEncSigned), {Kind: KindPtr}}
	types[1].NameOff = 1
	strs := "\x00int\x00long\x00"

	guessed := buildSpec(t, types, strs)
	checkPointerSize(t, guessed, 0)
	rename(guessed)
	checkPointerSize(t, guessed, 0)

	renamed := buildSpec(t, types, strs)
	rename(renamed)
	checkPointerSize(t, renamed, 4)
}

// TestMergeSplitPointerSize checks that MergeSplit's spec has the pointer
// size split BTF on the same base would have: the module's own, or else the
// base's, set or guessed, or else a guess from the base types first.
func TestMergeSplitPointerSize(t *testing.T) {
	base := parseInts(t, nil, namedInt{"long", 8})
	module := func() *Spec { return parseInts(t, nil, namedInt{"long", 4}) }
	merge := func(base, module *Spec) *Spec {
		t.Helper()
		merged, err := MergeSplit(base, module)
		if err != nil {
			t.Fatalf("MergeSplit: %v", err)
		}
		return merged
	}

	if got := merge(base, module()).PointerSize(); got != 8 {
		t.Errorf("unguessed base: pointer size = %d, want the base long's 8", got)
	}
	set := module()
	if err := set.SetPointerSize(4); err != nil {
		t.Fatalf("SetPointerSize: %v", err)
	}
	if got := merge(base, set).PointerSize(); got != 4 {
		t.Errorf("module set to 4: pointer size = %d, want 4", got)
	}
	if err := base.SetPointerSize(4); err != nil {
		t.Fatalf("SetPointerSize: %v", err)
	}
	if got := merge(base, module()).PointerSize(); got != 4 {
		t.Errorf("base set to 4: pointer size = %d, want 4", got)
	}
}

// TestPointerSizeConcurrent guesses the pointer size of a shared spec from
// many goroutines at once, as the loads that share the kernel BTF do: every
// call gets the one guess. An unsynchronized guess gives the same answer, so
// only the race detector, with go test -race, catches one.
func TestPointerSizeConcurrent(t *testing.T) {
	spec := parseInts(t, nil, namedInt{"int", 4}, namedInt{"long", 4})
	var wg sync.WaitGroup
	sizes := make([]int, 16)
	for i := range sizes {
		wg.Go(func() { sizes[i] = spec.PointerSize() })
	}
	wg.Wait()
	for i, size := range sizes {
		if size != 4 {
			t.Errorf("call %d = %d, want 4", i, size)
		}
	}
}
