// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: init_arena_map_data, bpf_object__init_user_btf_maps, bpf_object__elf_collect, bpf_program__record_reloc, bpf_object__relocate, bpf_object__relocate_data, bpf_object__create_maps, bpf_map_mmap_sz, bpf_object__bind_arena, bpf_map__destroy

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"debug/elf"
	"fmt"
	"os"
	"slices"

	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// arenaSec is the ELF section of the global __arena variables: clang puts
// every global variable of address space 1 there.
const arenaSec = ".addr_space.1"

// arenaSection returns the index and the section of e's global __arena
// variables: the last non-empty, non-executable PROGBITS section named
// .addr_space.1. It returns 0 and nil when e has none; an empty section
// holds no variable and is skipped like any empty data section.
func arenaSection(e *objelf.Object) (int, *objelf.Section) {
	idx := 0
	var sec *objelf.Section
	for i := 1; i < len(e.Sections); i++ {
		s := &e.Sections[i]
		if s.Name == arenaSec && s.Type == elf.SHT_PROGBITS && s.Size > 0 && s.Flags&elf.SHF_EXECINSTR == 0 {
			idx, sec = i, s
		}
	}
	return idx, sec
}

// hasMapsSection reports whether e has a .maps section, the only place an
// ARENA map can be declared.
func hasMapsSection(e *objelf.Object) bool {
	return slices.ContainsFunc(e.Sections, func(s objelf.Section) bool {
		return s.Name == mapsSec
	})
}

// initArena finds the ARENA map among maps, the maps of the .maps section,
// and gives it a copy of the arena section's bytes as its initial value,
// which it also returns, along with the section's index; the object keeps
// both. The map also keeps the pointers its variables store in each other,
// which collectArenaRelos resolves. The checks run only when e has a .maps
// section: a second ARENA map fails with EINVAL, global __arena variables
// without an ARENA map with ENOENT, and a pointer the arena cannot hold
// with the errno collectArenaRelos gives. An object without a .maps section
// keeps the index, so the open refuses each reference to the variables as
// checkArenaRelos describes.
func initArena(e *objelf.Object, maps []*BpfMap) (arena *BpfMap, shndx int, data []byte, err error) {
	shndx, sec := arenaSection(e)
	if !hasMapsSection(e) {
		return nil, shndx, nil, nil
	}

	for _, m := range maps {
		if m.mapType != BPF_MAP_TYPE_ARENA {
			continue
		}
		if arena != nil {
			return nil, 0, nil, &Error{Op: "bpf_object__open", Errno: unix.EINVAL, Log: fmt.Sprintf(
				"map '%s': only single ARENA map is supported (map '%s' is also ARENA)", m.name, arena.name)}
		}
		arena = m
		if sec != nil {
			data = slices.Clone(sec.Data)
			m.initialValue = data
		}
	}
	if sec != nil && arena == nil {
		return nil, 0, nil, &Error{Op: "bpf_object__open", Errno: unix.ENOENT, Log: fmt.Sprintf(
			"elf: sec '%s': to use global __arena variables the ARENA map should be explicitly declared in SEC(\".maps\")", arenaSec)}
	}
	if sec != nil && arena != nil {
		ptrs, err := collectArenaRelos(e, sec)
		if err != nil {
			return nil, 0, nil, err
		}
		arena.arenaPtrs = ptrs
	}
	return arena, shndx, data, nil
}

// arenaRelocMessage is libbpf's reason for refusing the reference to a
// global __arena variable at instruction insnIdx of p in an object without
// an ARENA map.
func arenaRelocMessage(p *BpfProgram, insnIdx int) string {
	return fmt.Sprintf("prog '%s': bad arena data relocation at insn %d, no arena maps defined", p.name, insnIdx)
}

// checkArenaRelos refuses the first ld_imm64 of programs that refers to a
// variable in arenaShndx, the arena section of e, with LIBBPF_ERRNO__RELOC,
// because the object has no ARENA map to resolve it to. The open runs it
// only for an object with __arena variables and no .maps section, the one
// case initArena lets through. A relocation of another instruction against
// the section is the load's to refuse, as for every other section.
func checkArenaRelos(e *objelf.Object, programs []*BpfProgram, arenaShndx int) error {
	for _, p := range programs {
		for _, rel := range p.relocs {
			if int(rel.SymbolIndex) >= len(e.Symbols) || int(e.Symbols[rel.SymbolIndex].SectionIndex) != arenaShndx {
				continue
			}
			off := int(rel.Offset)
			if off+bpfInsnLength > len(p.insns) || decodeBpfInsn(p.insns[off:]).Code != bpfLD|bpfImm|bpfSizeDW {
				continue
			}
			return &Error{Op: "bpf_object__open", Errno: libbpfErrnoReloc, Log: arenaRelocMessage(p, off/bpfInsnLength)}
		}
	}
	return nil
}

// arenaMmapSize is the size of the arena of the ARENA map m: max_entries
// pages.
func arenaMmapSize(m *BpfMap) int {
	return os.Getpagesize() * int(m.maxEntries)
}

// layoutArena checks that the object's ARENA map can hold its global
// __arena variables, rounded up to whole pages, and fails with E2BIG
// otherwise. It then places the variables at the end of the arena when
// fullRange reports that the verifier takes an ld_imm64 of a map value at
// any offset, which keeps them away from the start the programs allocate
// from, and at its start otherwise. It does nothing for an object without
// an ARENA map.
func layoutArena(obj *BpfObject, fullRange func() bool) error {
	m := obj.arenaMap
	if m == nil {
		return nil
	}
	dataSz := roundup(obj.arenaDataSz, os.Getpagesize())
	mmapSz := arenaMmapSize(m)
	if dataSz > mmapSz {
		return &Error{Op: "bpf_object__relocate", Errno: unix.E2BIG, Log: fmt.Sprintf(
			"map '%s': declared ARENA map size (%d) is too small to hold global __arena variables of size %d",
			m.name, mmapSz, obj.arenaDataSz)}
	}
	if fullRange() {
		obj.arenaDataOff = mmapSz - dataSz
	}
	return nil
}

// arenaDataOff is what a reference to a variable of the map m adds to the
// variable's offset: where layoutArena placed the variables for the
// object's ARENA map, 0 for any other map.
func arenaDataOff(m *BpfMap) uint32 {
	if m.obj == nil || m != m.obj.arenaMap {
		return 0
	}
	return uint32(m.obj.arenaDataOff)
}

// mmapArena maps the arena of the ARENA map m, which the load just created,
// shared and writable at an address the kernel picks, before any program
// loads: the verifier needs the arena's user address. It then copies the
// object's global __arena variables to the place layoutArena chose, turns
// the pointers the variables store in each other into addresses in the
// mapping, and drops the object's copy, so BpfMapInitialValue returns the
// mapping from then on. The mapping stays until BpfObjectClose, even when
// the load fails later. A failed mmap returns its errno.
func mmapArena(m *BpfMap) error {
	mem, err := unix.Mmap(m.fd, 0, arenaMmapSize(m), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		errno := errnoFromError(err)
		return &Error{Op: "mmap", Errno: errno, Log: fmt.Sprintf("map '%s': failed to mmap arena: %s", m.name, libbpfErrstr(errno))}
	}
	m.mmaped = mem
	if obj := m.obj; obj != nil && obj.arenaData != nil {
		copy(mem[obj.arenaDataOff:], obj.arenaData)
		patchArenaPtrs(m.arenaPtrs, obj.arenaData, mem, obj.arenaDataOff)
		obj.arenaData = nil
		m.arenaPtrs = nil
		m.initialValue = nil
	}
	return nil
}

// bindArena binds the object's arena to the program whose load attr
// describes: the ARENA map's descriptor takes slot 0 of the object's fd
// array, which a kfunc call never names because offset 0 stands for
// vmlinux, and attr sends the array with its count, so the kernel binds
// every map in it to the program. A program has an arena only when an
// instruction refers to the map, but the kernel can hand it arena pointers
// all the same, as struct_ops arguments or kfunc return values, and the
// verifier refuses those without one. Nothing is bound when the object has
// no ARENA map, when the map is not created, when fdArrayCnt reports that
// the kernel has no fd_array_cnt, or for a program loaded for a network
// interface, which the kernel keeps away from an arena; the probe runs
// only for an object with an ARENA map.
func bindArena(obj *BpfObject, attr *sys.ProgLoadAttr, fdArrayCnt func() bool) {
	m := obj.arenaMap
	if m == nil || !fdArrayCnt() {
		return
	}
	if !m.autocreate || m.fd < 0 || attr.ProgIfindex != 0 {
		return
	}
	if len(obj.fdArray) == 0 {
		obj.fdArray = []int32{0}
	}
	obj.fdArray[0] = int32(m.fd)
	attr.FdArrayCnt = uint32(len(obj.fdArray))
}
