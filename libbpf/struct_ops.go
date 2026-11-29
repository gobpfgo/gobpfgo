// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: struct bpf_struct_ops, bpf_object_init_struct_ops, init_struct_ops_maps, bpf_object__collect_st_ops_relos, find_struct_ops_map_by_offset, find_member_by_offset, find_member_by_name, resolve_func_ptr, bpf_map__is_struct_ops, btf__resolve_type

package libbpf

import (
	"debug/elf"
	"fmt"
	"strings"
	"syscall"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// The struct_ops data sections. Each variable in one is a struct_ops map; a
// map of the link section is registered through a BPF link, and a section
// whose name starts with '?' is not created by default.
const (
	structOpsSec     = ".struct_ops"
	structOpsLinkSec = ".struct_ops.link"
)

// libbpfErrnoReloc is libbpf's LIBBPF_ERRNO__RELOC, the error code of a
// relocation the library cannot apply. It lies above the kernel errno range.
const libbpfErrnoReloc syscall.Errno = 4005

// btfResolveDepth is how many modifiers, typedefs and variables a type is
// followed through before it counts as a cycle, libbpf's
// MAX_RESOLVE_DEPTH.
const btfResolveDepth = 32

// structOps is what a struct_ops map holds besides its definition: the
// local value, the programs its function pointers refer to and, after the
// load prepared it, the kernel value.
type structOps struct {
	// typeID is the map variable's struct in the object BTF, and data the
	// variable's bytes from its section: the local value image. A function
	// pointer member keeps the bytes of the section, normally zero; the
	// program it refers to is in progs.
	typeID uint32
	data   []byte

	// progs holds, for each member of the local struct, the program its
	// function pointer refers to, or nil.
	progs []*BpfProgram

	// kernVData is the kernel's value, the bpf_struct_ops_<name> struct
	// around the kernel's struct, which the load builds from data. Each
	// member with a program has its kernVData offset in kernFuncOff, where
	// the load writes the program's descriptor once the program is loaded.
	kernFuncOff []uint32
	kernVData   []byte
}

// bpfMapIsStructOps reports whether m is a struct_ops map.
func bpfMapIsStructOps(m *BpfMap) bool {
	return m.mapType == BPF_MAP_TYPE_STRUCT_OPS
}

// isStructOpsSection reports whether s holds struct_ops variables: a
// non-empty, non-executable PROGBITS section named .struct_ops or
// .struct_ops.link, with or without a leading '?'.
func isStructOpsSection(s *objelf.Section) bool {
	if s.Type != elf.SHT_PROGBITS || s.Size == 0 || s.Flags&elf.SHF_EXECINSTR != 0 {
		return false
	}
	name := strings.TrimPrefix(s.Name, "?")
	return name == structOpsSec || name == structOpsLinkSec
}

// structOpsError returns the open error of a struct_ops map or relocation.
func structOpsError(errno syscall.Errno, format string, args ...any) error {
	return &Error{Op: "bpf_object__open", Errno: errno, Log: fmt.Sprintf(format, args...)}
}

// initStructOpsMaps returns a map for each variable of the struct_ops
// sections of e, in ELF section order and, within a section, in the order
// of its DATASEC, which the open sorted by offset. See
// initStructOpsSectionMaps.
func initStructOpsMaps(e *objelf.Object, spec *btf.Spec) ([]*BpfMap, error) {
	var maps []*BpfMap
	for i := 1; i < len(e.Sections); i++ {
		s := &e.Sections[i]
		if !isStructOpsSection(s) {
			continue
		}
		secMaps, err := initStructOpsSectionMaps(spec, s)
		if err != nil {
			return nil, err
		}
		maps = append(maps, secMaps...)
	}
	return maps, nil
}

// initStructOpsSectionMaps returns a BPF_MAP_TYPE_STRUCT_OPS map for each
// variable of the struct_ops section s, named after the variable, with a
// 4-byte key, one entry, the variable's struct as the BTF value type and a
// value of the struct's size, holding a copy of the variable's bytes. A map
// of the link section gets BPF_F_LINK. When the section name starts with
// '?', the first variable's map is not created by default; libbpf drops the
// '?' from the name it checks once that map is made, so the section's other
// maps are created and the link check sees the name without it.
//
// The section needs its DATASEC, and every variable a named struct that
// fits in the section; otherwise the open fails with EINVAL, or ENOTSUP for
// an anonymous type.
func initStructOpsSectionMaps(spec *btf.Spec, s *objelf.Section) ([]*BpfMap, error) {
	secName := s.Name
	ds := spec.Find(secName, btf.KindDatasec)
	if ds == nil {
		return nil, structOpsError(unix.EINVAL, "struct_ops init: DATASEC %s not found", secName)
	}

	var maps []*BpfMap
	for _, vsi := range ds.DataSec {
		v, err := spec.TypeByID(vsi.Type)
		if err != nil {
			return nil, structOpsError(unix.EINVAL, "struct_ops init: %v", err)
		}
		typeID, err := btfResolveType(spec, vsi.Type)
		if err != nil {
			return nil, structOpsError(unix.EINVAL, "struct_ops init: Cannot resolve var type_id %d in DATASEC %s", vsi.Type, secName)
		}
		t, _ := spec.TypeByID(typeID)
		if t.Name == "" {
			return nil, structOpsError(unix.ENOTSUP, "struct_ops init: anonymous type is not supported")
		}
		if t.Kind != btf.KindStruct {
			return nil, structOpsError(unix.EINVAL, "struct_ops init: %s is not a struct", t.Name)
		}

		m := newStructOpsMap(v.Name, s.Index, vsi.Offset, typeID, t)
		if rest, ok := strings.CutPrefix(secName, "?"); ok {
			m.autocreate = false
			secName = rest
		}
		if secName == structOpsLinkSec {
			m.mapFlags = BPF_F_LINK
		}
		end := uint64(vsi.Offset) + uint64(t.SizeOrType)
		if end > uint64(len(s.Data)) {
			return nil, structOpsError(unix.EINVAL, "struct_ops init: var %s is beyond the end of DATASEC %s", v.Name, secName)
		}
		m.stOps.data = append([]byte(nil), s.Data[vsi.Offset:end]...)
		maps = append(maps, m)
	}
	return maps, nil
}

// newStructOpsMap returns the struct_ops map of the variable name at offset
// secOffset of section secIdx, whose type is t, the struct typeID.
func newStructOpsMap(name string, secIdx int, secOffset, typeID uint32, t *btf.Type) *BpfMap {
	return &BpfMap{
		name:           name,
		symbolName:     name,
		secIdx:         secIdx,
		secOffset:      secOffset,
		mapType:        BPF_MAP_TYPE_STRUCT_OPS,
		keySize:        4,
		valueSize:      t.SizeOrType,
		maxEntries:     1,
		btfValueTypeID: typeID,
		autocreate:     true,
		autoattach:     true,
		fd:             -1,
		innerMapFD:     -1,
		modBTFFD:       -1,
		stOps: &structOps{
			typeID:      typeID,
			progs:       make([]*BpfProgram, len(t.Members)),
			kernFuncOff: make([]uint32, len(t.Members)),
		},
	}
}

// btfResolveType follows modifiers, typedefs and variables from id and
// returns the first other type's ID. void, an unknown ID or a chain longer
// than btfResolveDepth is EINVAL.
func btfResolveType(spec *btf.Spec, id uint32) (uint32, error) {
	for range btfResolveDepth {
		t, err := spec.TypeByID(id)
		if err != nil || t.Kind == btf.KindVoid {
			return 0, unix.EINVAL
		}
		switch t.Kind {
		case btf.KindVolatile, btf.KindConst, btf.KindRestrict, btf.KindTypeTag, btf.KindTypedef, btf.KindVar:
			id = t.SizeOrType
		default:
			return id, nil
		}
	}
	return 0, unix.EINVAL
}

// collectStOpsRelos records, for each relocation in a struct_ops section of
// e, the program a function pointer member of a struct_ops map refers to.
// programs must be sorted with cmpProgs. The relocation must fall inside a
// map's value, on a member that is a function pointer, against a
// struct_ops program; otherwise the open fails with EINVAL, or with
// libbpf's format or relocation error for a bad symbol, a program offset
// off an instruction boundary or a symbol in a special section.
func collectStOpsRelos(e *objelf.Object, spec *btf.Spec, maps []*BpfMap, programs []*BpfProgram) error {
	for _, rel := range e.Relocations {
		if rel.SectionIndex <= 0 || rel.SectionIndex >= len(e.Sections) || !isStructOpsSection(&e.Sections[rel.SectionIndex]) {
			continue
		}
		if err := collectStOpsRelo(e, spec, maps, programs, rel); err != nil {
			return err
		}
	}
	return nil
}

// collectStOpsRelo records the program the relocation rel gives a member of
// a struct_ops map. See collectStOpsRelos.
func collectStOpsRelo(e *objelf.Object, spec *btf.Spec, maps []*BpfMap, programs []*BpfProgram, rel objelf.Reloc) error {
	if int(rel.SymbolIndex) >= len(e.Symbols) {
		return structOpsError(libbpfErrnoFormat, "struct_ops reloc: symbol %x not found", rel.SymbolIndex)
	}
	sym := e.Symbols[rel.SymbolIndex]
	m := findStructOpsMapByOffset(maps, rel.SectionIndex, rel.Offset)
	if m == nil {
		return structOpsError(unix.EINVAL, "struct_ops reloc: cannot find map at rel->r_offset %d", rel.Offset)
	}

	moff := uint32(rel.Offset) - m.secOffset
	if sym.SectionIndex >= elf.SHN_LORESERVE {
		return structOpsError(libbpfErrnoReloc, "struct_ops reloc %s: rel->r_offset %d shdr_idx %d unsupported non-static function",
			m.name, rel.Offset, sym.SectionIndex)
	}
	if sym.Value%bpfInsnSize != 0 {
		return structOpsError(libbpfErrnoFormat, "struct_ops reloc %s: invalid target program offset %d", m.name, sym.Value)
	}

	t, err := spec.TypeByID(m.stOps.typeID)
	if err != nil {
		return structOpsError(unix.EINVAL, "struct_ops reloc %s: %v", m.name, err)
	}
	idx := findMemberByOffset(t, moff*8)
	if idx < 0 {
		return structOpsError(unix.EINVAL, "struct_ops reloc %s: cannot find member at moff %d", m.name, moff)
	}
	member := &t.Members[idx]
	if !resolveFuncPtr(spec, member.Type) {
		return structOpsError(unix.EINVAL, "struct_ops reloc %s: cannot relocate non func ptr %s", m.name, member.Name)
	}

	prog := findProgBySecInsn(programs, int(sym.SectionIndex), int(sym.Value/bpfInsnSize))
	if prog == nil {
		return structOpsError(unix.EINVAL, "struct_ops reloc %s: cannot find prog at shdr_idx %d to relocate func ptr %s",
			m.name, sym.SectionIndex, member.Name)
	}
	if prog.progType != BPF_PROG_TYPE_STRUCT_OPS {
		return structOpsError(unix.EINVAL, "struct_ops reloc %s: prog %s is not struct_ops BPF program", m.name, prog.name)
	}
	m.stOps.progs[idx] = prog
	return nil
}

// findStructOpsMapByOffset returns the struct_ops map whose value covers
// byte offset off of section secIdx, or nil.
func findStructOpsMapByOffset(maps []*BpfMap, secIdx int, off uint64) *BpfMap {
	for _, m := range maps {
		if !bpfMapIsStructOps(m) || m.stOps == nil || m.secIdx != secIdx {
			continue
		}
		if uint64(m.secOffset) <= off && off-uint64(m.secOffset) < uint64(m.valueSize) {
			return m
		}
	}
	return nil
}

// findMemberByOffset returns the index of the member of struct t at bit
// offset bitOff, or -1.
func findMemberByOffset(t *btf.Type, bitOff uint32) int {
	for i := range t.Members {
		if t.Members[i].Offset == bitOff {
			return i
		}
	}
	return -1
}

// findMemberByName returns the index of the member of struct t named name,
// or -1.
func findMemberByName(t *btf.Type, name string) int {
	for i := range t.Members {
		if t.Members[i].Name == name {
			return i
		}
	}
	return -1
}

// resolveFuncPtr reports whether type id of spec is a pointer to a function
// prototype, modifiers and typedefs skipped on both sides of the pointer.
func resolveFuncPtr(spec *btf.Spec, id uint32) bool {
	t, _ := skipModsAndTypedefs(spec, id)
	if t == nil || t.Kind != btf.KindPtr {
		return false
	}
	t, _ = skipModsAndTypedefs(spec, t.SizeOrType)
	return t != nil && t.Kind == btf.KindFuncProto
}
