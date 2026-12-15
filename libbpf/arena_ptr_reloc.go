// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: relocate_arena_ptrs, bpf_object__collect_arena_relos, bpf_object__collect_relos, bpf_object__populate_internal_map

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"

	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
)

// arenaPtr is one pointer stored in a global __arena variable, which the
// load turns into an address: at is where the pointer is in the arena,
// from its start, and target is the variable it points to, also from the
// arena's start.
type arenaPtr struct {
	at     int
	target int
}

// rBPF64Abs64 is the relocation type of an absolute 64-bit offset a BPF
// object stores in place, which a pointer in the arena is.
const rBPF64Abs64 = 2

// collectArenaRelos resolves the relocations of the arena section sec of
// the object e and returns the pointers it stores. A pointer stored in a
// variable of the section points at a variable of the arena, in sec or in
// the bss section layout names, and the store holds the offset from that
// variable's start, so a relocation of another type, or one against a
// variable of another section, fails with LIBBPF_ERRNO__RELOC and libbpf's
// message. A target in the bss section is placed where layout puts it in
// the image. A relocation whose symbol the object lacks fails with
// LIBBPF_ERRNO__FORMAT.
func collectArenaRelos(e *objelf.Object, sec *objelf.Section, layout arenaLayout) ([]arenaPtr, error) {
	ptrs := make([]arenaPtr, 0, len(sec.Relocs))
	for i, rel := range sec.Relocs {
		if int(rel.SymbolIndex) >= len(e.Symbols) {
			prWarn("sec '.rel%s': symbol #%d not found for relo #%d\n", arenaSec, rel.SymbolIndex, i)
			return nil, &Error{Op: "bpf_object__open", Errno: libbpfErrnoFormat}
		}
		sym := e.Symbols[rel.SymbolIndex]
		shndx := int(sym.SectionIndex)
		if rel.Type != rBPF64Abs64 || (shndx != sec.Index && (layout.bssShndx == 0 || shndx != layout.bssShndx)) {
			prWarn("sec '%s': pointer to '%s' at offset %d: it's not in arena\n", arenaSec, sym.Name, rel.Offset)
			return nil, &Error{Op: "bpf_object__open", Errno: libbpfErrnoReloc}
		}
		target := int(sym.Value)
		if layout.bssShndx != 0 && shndx == layout.bssShndx {
			target += layout.bssOff
		}
		ptrs = append(ptrs, arenaPtr{at: int(rel.Offset), target: target})
	}
	return ptrs, nil
}

// patchArenaPtrs turns the values the image stores into addresses in the
// mapped arena, which holds the image at off: the program reads the arena
// through the same mapping, so the address is the same for both. Each
// pointer is the value the image holds, the offset of a variable from the
// section's start, or a non-zero value BpfMapSetInitialValue set, plus the
// address of the mapping's first byte and where that variable is in the
// arena. The mapping's address comes from sys.AddrOf; nothing is read
// through it. A pointer whose 8 bytes are not in the image is left alone.
func patchArenaPtrs(ptrs []arenaPtr, image, mem []byte, off int) {
	start := sys.AddrOf(mem)
	for _, p := range ptrs {
		if p.at < 0 || p.at+8 > len(image) {
			continue
		}
		value := binary.NativeEndian.Uint64(image[p.at:])
		binary.NativeEndian.PutUint64(mem[off+p.at:], start+value+uint64(off)+uint64(p.target))
	}
}
