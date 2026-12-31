// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: bpf_object__collect_map_relos, init_map_in_map_slots, init_prog_array_slots, bpf_object_init_prog_arrays

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// mapSlotPtrSize is the size of a pointer in a .maps definition's values
// array: a BPF pointer, 8 bytes on every host.
const mapSlotPtrSize = 8

// collectMapRelos reads the relocations of obj's .maps section, which a
// values member's initializers such as .values = { [0] = &inner } leave:
// each one sets a slot of the map whose variable holds its 8-byte pointer
// to the map or program its symbol names. The slot is the pointer's index
// in the definition's last member, which must be values. A map-in-map's
// slot gets the map of the .maps section named by the symbol, and a hash of
// maps with one must have a 4-byte key. A program array's slot gets the
// entry-point program named by the symbol, which must start where the
// symbol does. The slots grow to the highest one set, and the ones between
// stay nil.
//
// Each refusal is an *Error of the open with libbpf's errno and, where
// libbpf prints one, its message: LIBBPF_ERRNO__FORMAT for a relocation
// without a symbol, EINVAL for one outside every map's variable, in a map
// of another type, outside the values member or between two slots,
// LIBBPF_ERRNO__RELOC for a map-in-map symbol outside .maps and for a
// program-array symbol whose program sits elsewhere, ESRCH for a name that
// is no map or entry-point program, and EINVAL for a hash of maps whose key
// is not 4 bytes.
func collectMapRelos(obj *BpfObject) error {
	e := obj.elf
	mapsShndx := sectionIndexByName(e, mapsSec)
	if mapsShndx == 0 {
		return nil
	}

	var ds *btf.Type
	relIdx := 0
	for _, rel := range e.Relocations {
		if rel.SectionIndex != mapsShndx {
			continue
		}
		if ds == nil {
			if obj.btf != nil {
				ds = obj.btf.Find(mapsSec, btf.KindDatasec)
			}
			if ds == nil {
				return &Error{Op: "bpf_object__open", Errno: unix.EINVAL}
			}
		}
		if err := collectMapRelo(obj, ds, mapsShndx, relIdx, rel); err != nil {
			return err
		}
		relIdx++
	}
	return nil
}

// collectMapRelo records the slot the .maps relocation rel, number relIdx
// of the section, initializes, as collectMapRelos describes. ds is the
// .maps DATASEC and mapsShndx the index of the .maps section.
func collectMapRelo(obj *BpfObject, ds *btf.Type, mapsShndx, relIdx int, rel objelf.Reloc) error {
	e := obj.elf
	if int(rel.SymbolIndex) >= len(e.Symbols) {
		return mapDefError(libbpfErrnoFormat, ".maps relo #%d: symbol %x not found", relIdx, rel.SymbolIndex)
	}
	sym := e.Symbols[rel.SymbolIndex]
	name := sym.Name

	m, vi := findMapByRelOffset(obj, ds, mapsShndx, rel.Offset)
	if m == nil {
		return mapDefError(unix.EINVAL, ".maps relo #%d: cannot find map '%s' at rel->r_offset %d", relIdx, name, rel.Offset)
	}

	var targMap *BpfMap
	var targProg *BpfProgram
	switch {
	case bpfMapTypeIsMapInMap(m.mapType):
		if int(sym.SectionIndex) != mapsShndx {
			return mapDefError(libbpfErrnoReloc, ".maps relo #%d: '%s' isn't a BTF-defined map", relIdx, name)
		}
		if m.mapType == BPF_MAP_TYPE_HASH_OF_MAPS && m.keySize != 4 {
			return mapDefError(unix.EINVAL, ".maps relo #%d: hash-of-maps '%s' should have key size %d.", relIdx, m.name, 4)
		}
		if targMap = BpfObjectFindMapByName(obj, name); targMap == nil {
			return mapDefError(unix.ESRCH, ".maps relo #%d: '%s' isn't a valid map reference", relIdx, name)
		}
	case m.mapType == BPF_MAP_TYPE_PROG_ARRAY:
		if targProg = BpfObjectFindProgramByName(obj, name); targProg == nil {
			return mapDefError(unix.ESRCH, ".maps relo #%d: '%s' isn't a valid program reference", relIdx, name)
		}
		if targProg.secIdx != int(sym.SectionIndex) || uint64(targProg.secInsnOff)*bpfInsnSize != sym.Value ||
			progIsSubprog(obj, targProg) {
			return mapDefError(libbpfErrnoReloc, ".maps relo #%d: '%s' isn't an entry-point program", relIdx, name)
		}
	default:
		return &Error{Op: "bpf_object__open", Errno: unix.EINVAL}
	}

	slot, ok := mapRelSlot(obj.btf, vi, rel.Offset)
	if !ok {
		return &Error{Op: "bpf_object__open", Errno: unix.EINVAL}
	}
	if targMap != nil {
		if slot >= len(m.initMapSlots) {
			m.initMapSlots = append(m.initMapSlots, make([]*BpfMap, slot+1-len(m.initMapSlots))...)
		}
		m.initMapSlots[slot] = targMap
	} else {
		if slot >= len(m.initProgSlots) {
			m.initProgSlots = append(m.initProgSlots, make([]*BpfProgram, slot+1-len(m.initProgSlots))...)
		}
		m.initProgSlots[slot] = targProg
	}
	return nil
}

// findMapByRelOffset returns the first map of obj's .maps section whose
// variable, as the .maps DATASEC ds places it, holds the 8 bytes at off,
// with the variable's place, or nil when there is none.
func findMapByRelOffset(obj *BpfObject, ds *btf.Type, mapsShndx int, off uint64) (*BpfMap, btf.VarSecInfo) {
	for _, m := range obj.maps {
		if m.secIdx != mapsShndx || m.btfVarIdx >= len(ds.DataSec) {
			continue
		}
		vi := ds.DataSec[m.btfVarIdx]
		if uint64(vi.Offset) <= off && off+mapSlotPtrSize <= uint64(vi.Offset)+uint64(vi.Size) {
			return m, vi
		}
	}
	return nil, btf.VarSecInfo{}
}

// mapRelSlot returns the slot of a .maps relocation at off in the variable
// vi: the index of the 8-byte pointer at off in the definition's last
// member, which must be values. It reports false when the definition has
// no members, its last member is not values, or off is before that member
// or between two pointers.
func mapRelSlot(spec *btf.Spec, vi btf.VarSecInfo, off uint64) (int, bool) {
	v, err := spec.TypeByID(vi.Type)
	if err != nil {
		return 0, false
	}
	def, _ := skipModsAndTypedefs(spec, v.SizeOrType)
	if def == nil || len(def.Members) == 0 {
		return 0, false
	}
	last := def.Members[len(def.Members)-1]
	if last.Name != "values" {
		return 0, false
	}
	moff := uint64(last.Offset / 8)
	rel := off - uint64(vi.Offset)
	if rel < moff || (rel-moff)%mapSlotPtrSize != 0 {
		return 0, false
	}
	return int((rel - moff) / mapSlotPtrSize), true
}

// initMapInMapSlots writes the slots the open read for the map-in-map m,
// which the load just created: each slot that names a map gets the map's
// descriptor, with a 4-byte index as the key. A target that is not created
// keeps the placeholder descriptor from open time, which the kernel would
// refuse with a less clear error, so such a slot fails with EINVAL and
// libbpf's message before any update. A reused target has a real descriptor
// and stays allowed even with its autocreate flag clear. The first update the
// kernel refuses fails with its errno and libbpf's message, and the slots are
// dropped once all are written.
func initMapInMapSlots(m *BpfMap) error {
	for i, targ := range m.initMapSlots {
		if targ == nil {
			continue
		}

		if !targ.autocreate && !targ.reused {
			return &Error{
				Op:    "bpf_object__load",
				Errno: unix.EINVAL,
				Log:   fmt.Sprintf("map '%s': slot [%d] map '%s' is not created", m.name, i, targ.name),
			}
		}

		fd := targ.fd
		if err := updateSlot(m, i, fd); err != nil {
			errno := errnoFromError(err)
			return &Error{
				Op:    "bpf_map_update_elem",
				Errno: errno,
				Log: fmt.Sprintf("map '%s': failed to initialize slot [%d] to map '%s' fd=%d: %s",
					m.name, i, targ.name, fd, libbpfErrstr(errno)),
			}
		}
	}
	m.initMapSlots = nil
	return nil
}

// initProgArrays writes the slots of each program array of obj that the
// open read slots for, once the load has loaded the AUTO programs, as
// initProgArraySlots describes. It stops at the first failure.
func initProgArrays(obj *BpfObject) error {
	for _, m := range obj.maps {
		if len(m.initProgSlots) == 0 || m.mapType != BPF_MAP_TYPE_PROG_ARRAY {
			continue
		}
		if err := initProgArraySlots(m); err != nil {
			return err
		}
	}
	return nil
}

// initProgArraySlots writes the slots the open read for the program array
// m: each slot that names a program gets the program's descriptor, with a
// 4-byte index as the key. A MANUAL program that is not loaded is EINVAL
// before the kernel sees it. A program that is not loaded for another
// reason, such as a DISABLED one, is passed as libbpf's bpf_program__fd
// gives it, -ENOENT, which the kernel refuses. The first update the kernel
// refuses fails with its errno, and each refusal carries libbpf's message.
// The slots are dropped once all are written.
func initProgArraySlots(m *BpfMap) error {
	for i, p := range m.initProgSlots {
		if p == nil {
			continue
		}
		if p.loadStrategy == BPF_PROG_LOAD_STRATEGY_MANUAL && p.fd < 0 {
			return &Error{
				Op:    "bpf_object__load",
				Errno: unix.EINVAL,
				Log:   fmt.Sprintf("map '%s': slot [%d] prog '%s' is MANUAL but not loaded", m.name, i, p.name),
			}
		}
		fd := p.fd
		if fd < 0 {
			fd = -int(unix.ENOENT)
		}
		if err := updateSlot(m, i, fd); err != nil {
			errno := errnoFromError(err)
			return &Error{
				Op:    "bpf_map_update_elem",
				Errno: errno,
				Log: fmt.Sprintf("map '%s': failed to initialize slot [%d] to prog '%s' fd=%d: %s",
					m.name, i, p.name, fd, libbpfErrstr(errno)),
			}
		}
	}
	m.initProgSlots = nil
	return nil
}

// updateSlot sets slot i of the map m, whose keys and values are 4 bytes,
// to the descriptor fd with BPF_MAP_UPDATE_ELEM and flags 0.
func updateSlot(m *BpfMap, i, fd int) error {
	key := binary.NativeEndian.AppendUint32(nil, uint32(i))
	value := binary.NativeEndian.AppendUint32(nil, uint32(int32(fd)))
	return sys.MapUpdateElem(m.fd, key, value, 0)
}
