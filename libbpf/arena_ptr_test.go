// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"os"
	"testing"

	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// arenaPtrObjects are the objects of the arena pointer tests: one that
// stores a pointer into the arena and one that stores a pointer outside it.
const (
	arenaPtrObject         = "arena_ptr.bpf.o"
	arenaPtrBadRelocObject = "arena_ptr_bad_reloc.bpf.o"
)

// TestArenaPtrOpenBadRelocOpensWithARelocError checks libbpf's refusal of an
// arena variable that holds the address of a variable outside the arena.
func TestArenaPtrOpenBadRelocOpensWithARelocError(t *testing.T) {
	_, err := BpfObjectOpenFile(progsDir+"/"+arenaPtrBadRelocObject, nil)
	if err == nil {
		t.Fatal("open of an arena pointer outside the arena succeeded")
	}
	if got := errnoOf(err); got != libbpfErrnoReloc {
		t.Errorf("open errno = %d, want LIBBPF_ERRNO__RELOC (%d): %v", got, libbpfErrnoReloc, err)
	}
}

// TestCollectArenaRelosMessages checks libbpf's warnings for the two
// refusals of a relocation in the arena section: a symbol index past the
// symbol table is LIBBPF_ERRNO__FORMAT, and a pointer to a symbol outside
// both arena sections is LIBBPF_ERRNO__RELOC.
func TestCollectArenaRelosMessages(t *testing.T) {
	e := &objelf.Object{Symbols: []objelf.Symbol{{}, {Name: "outside", SectionIndex: 3}}}
	tests := []struct {
		name  string
		rel   objelf.Reloc
		errno unix.Errno
		warn  string
	}{
		{"missing symbol", objelf.Reloc{SymbolIndex: 2, Type: rBPF64Abs64}, libbpfErrnoFormat,
			"libbpf: sec '.rel.addr_space.1': symbol #2 not found for relo #0\n"},
		{"symbol outside the arena", objelf.Reloc{Offset: 8, SymbolIndex: 1, Type: rBPF64Abs64}, libbpfErrnoReloc,
			"libbpf: sec '.addr_space.1': pointer to 'outside' at offset 8: it's not in arena\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sec := &objelf.Section{Index: 1, Relocs: []objelf.Reloc{tt.rel}}
			var err error
			msgs := capturePrints(t, func() { _, err = collectArenaRelos(e, sec, arenaLayout{shndx: 1}) })
			if got := errnoOf(err); got != tt.errno {
				t.Errorf("errno %d, want %d: %v", got, tt.errno, err)
			}
			if len(msgs) != 1 || msgs[0].Level != LIBBPF_WARN || msgs[0].Msg != tt.warn {
				t.Errorf("warnings %+v, want %q", msgs, tt.warn)
			}
		})
	}
}

// TestArenaPtrOpenResolvesPointers checks the open collects the arena
// section's relocations: one pointer in the image of arena_ptr.bpf.o, at
// the first of the two pointers the section holds.
func TestArenaPtrOpenResolvesPointers(t *testing.T) {
	obj := openProg(t, arenaPtrObject)

	ptrs := findArenaMap(t, obj).arenaPtrs
	if got := len(ptrs); got != 1 {
		t.Fatalf("%d arena pointers, want 1", got)
	}
	// arena_ptr is the second 8-byte variable of the globals, after
	// arena_counter, and it points at arena_counter.
	if want := (arenaPtr{at: 8, target: 0}); ptrs[0] != want {
		t.Errorf("arena pointer = %+v, want %+v", ptrs[0], want)
	}
}

// TestPatchArenaPtrs checks the pointer patching on an image alone: the
// value the image holds, an offset from the section's start, becomes the
// address of the variable it points to in the mapping the image is copied
// into, at either placement, and a pointer whose 8 bytes are not in the
// image is skipped.
func TestPatchArenaPtrs(t *testing.T) {
	empty := make([]byte, 24)
	binary.NativeEndian.PutUint64(empty[8:], 0)  // arena_ptr = &arena_counter
	binary.NativeEndian.PutUint64(empty[16:], 0) // a second pointer to arena_counter
	ptrs := []arenaPtr{{at: 8, target: 0}, {at: 16, target: 0}, {at: 40, target: 0}}

	for _, off := range []int{0, 0x2000} {
		image := append([]byte(nil), empty...)
		mem := make([]byte, off+len(image))
		copy(mem[off:], image)
		patchArenaPtrs(ptrs, image, mem, off)
		base := sys.AddrOf(mem[off:])
		if got := binary.NativeEndian.Uint64(mem[off+8:]); got != base {
			t.Errorf("offset %d: arena_ptr = %#x, want %#x", off, got, base)
		}
		if got := binary.NativeEndian.Uint64(mem[off+16:]); got != base {
			t.Errorf("offset %d: second pointer = %#x, want %#x", off, got, base)
		}
	}
}

// TestArenaPtrLoad loads arena_ptr.bpf.o, which reads through a pointer it
// keeps in the arena: the load turns the pointer into an address in the
// mapped arena, the program counts its run and records the value it read,
// and the pointer in the mapped arena is the address of the variable.
func TestArenaPtrLoad(t *testing.T) {
	skipWithoutArena(t)

	obj := openProg(t, arenaPtrObject)
	rodata := BpfObjectFindMapByName(obj, ".rodata")
	tgid := binary.NativeEndian.AppendUint32(nil, uint32(os.Getpid()))
	mustSucceed(t, "set target_tgid", BpfMapSetInitialValue(rodata, tgid))
	m := findArenaMap(t, obj)
	image := BpfMapInitialValue(m)
	loadOrSkip(t, obj)

	at := obj.arenaDataOff + 8
	ptr := binary.NativeEndian.Uint64(m.mmaped[at:])
	if want := sys.AddrOf(m.mmaped[obj.arenaDataOff:]); ptr != want {
		t.Errorf("arena pointer = %#x, want the address of arena_counter %#x", ptr, want)
	}
	if got := m.mmaped[obj.arenaDataOff : obj.arenaDataOff+len(image)]; binary.NativeEndian.Uint64(got[8:]) != ptr {
		t.Errorf("mapped image %x does not hold the patched pointer", got)
	}

	p := findProgram(t, obj, "arena_rw")
	link, err := BpfProgramAttach(p)
	mustSucceed(t, "attach arena_rw", err)
	unix.Getppid()
	destroyLink(t, link)

	// arena_counter keeps the image's value, 40, since the test sets no
	// other; the program reads it through the pointer.
	bss := bssValue(t, obj)
	if got := binary.NativeEndian.Uint64(bss[0:]); got != 40 {
		t.Errorf("the program read %d through the arena pointer, want 40", got)
	}
}
