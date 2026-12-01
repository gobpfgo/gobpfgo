// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original BTF parser
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-source: src/libbpf.c
// libbpf-symbols: btf__parse, btf__find_by_name_kind, btf_fixup_datasec, btf_ensure_modifiable, btf_get_raw_data

// Package btf parses the BTF wire format used by BPF ELF objects.
//
// A Spec holds the header, the type table and the string table from a .BTF
// section. Type IDs index the table, with ID 0 reserved for void. Parse
// validates the header, the section bounds and every type record; it does not
// load anything into the kernel.
//
// The type model is a Go value per type with a kind-specific payload. It stays
// close to the wire format so later stages such as CO-RE can walk it without
// re-parsing. Parse indexes the records of the blob and decodes a type into
// its Go value the first time it is asked for, as libbpf reads a type from
// the blob when it is asked for; TypeKind and TypeName read a record
// without decoding it.
//
// Parse keeps a private copy of the blob. FixupDatasecSizes patches the
// DATASEC sizes to the ELF section sizes before BPF_BTF_LOAD. Dedup merges
// duplicate types and rebuilds the blob; NewSpec wraps types built by a
// caller, such as a linker, so they can be deduplicated and encoded.
package btf

import (
	"encoding/binary"
	"fmt"
	"sort"
	"sync/atomic"
	"syscall"
)

// Names of the DATASECs that back extern variables. The loader computes their
// sizes and variable offsets from the extern descriptors, and an extern VAR
// may have no ELF symbol, so the ELF-based DATASEC fixups leave them alone.
const (
	KconfigSec = ".kconfig"
	KsymsSec   = ".ksyms"
)

// isExternDatasec reports whether name is a DATASEC that backs externs.
func isExternDatasec(name string) bool {
	return name == KconfigSec || name == KsymsSec
}

// Header is the BTF header. The type, layout and string offsets are
// relative to the end of the header, not to the start of the blob.
// LayoutOff and LayoutLen place the optional kind layout section, which
// sits between the types and the strings; a header shorter than 32 bytes
// has neither field, and both are 0.
type Header struct {
	Magic     uint16
	Version   uint8
	Flags     uint8
	HdrLen    uint32
	TypeOff   uint32
	TypeLen   uint32
	StrOff    uint32
	StrLen    uint32
	LayoutOff uint32
	LayoutLen uint32
}

// Spec is a parsed BTF object. Type ID 0 is the void placeholder; TypeByID
// and Type return a type and TypeCnt bounds the IDs. Strings is the
// NUL-separated string table. The spec owns a private copy of the blob, so
// FixupDatasecSizes can patch it before BPF_BTF_LOAD.
//
// A parsed spec decodes a type, with its names and payload, the first time
// it is asked for and returns the same *Type from then on, so a change made
// through it is seen by every later caller. The names share one copy of the
// string table, which any of them keeps alive. Several goroutines may read
// a spec, decoding on first use included, as long as none changes it.
type Spec struct {
	Header    Header
	ByteOrder binary.ByteOrder
	Strings   []byte

	raw       []byte
	typeStart int

	// types holds the types the spec owns, the void placeholder at index 0
	// and then the types in ID order, a split spec's after its base's. A
	// nil entry is a type of raw that has not been asked for; offs holds
	// the offset of its record in the type section. A built spec has
	// every type and no offs. An entry is set once, atomically, so that
	// readers of a shared spec can decode types concurrently.
	types []atomic.Pointer[Type]
	offs  []uint32
	// swap is set when the blob is big-endian, for reading its records.
	swap bool

	// strs is Strings as one string, which strTable makes on first use
	// and setStrings drops.
	strs atomic.Pointer[string]

	// ptrSz is the size of a pointer in bytes that the spec assumes, 4 or
	// 8, or ptrSizeUnknown until PointerSize guesses it, or ptrSizeNone
	// after a guess that found none.
	ptrSz atomic.Int32

	// layout is the kind layout section, kept byte for byte as parsed, or
	// nil. Each encode writes it back between the types and the strings.
	// layoutEntries are its entries, one per kind, which size the records
	// of a kind the parser does not model.
	layout        []byte
	layoutEntries []layoutEntry

	// stringsDeduped is set when every string in Strings is unique, so
	// Dedup keeps the string table.
	stringsDeduped bool

	// mergedSplit is set by MergeSplit and ParseSplit: the base and module
	// type names come from two string tables, so the spec cannot be
	// deduplicated.
	mergedSplit bool

	// base is the base spec of a split spec from ParseSplit, and nil
	// otherwise. A split spec's types are the void placeholder and its own
	// types; type IDs below startID and string offsets below startStrOff
	// belong to base.
	base        *Spec
	startID     uint32
	startStrOff uint32
}

// Header lengths: the fields up to the string section, and the full header
// with the layout section fields, which NewSpec writes.
const (
	minHdrLen   = 24
	builtHdrLen = 32
)

// NewSpec returns a spec of types and strings built by the caller rather than
// parsed, such as a linker's output. types[0] is the void placeholder, every
// type ID refers to an entry of types and every name offset to a string in
// strings, whose first byte is the empty string. Each string must appear
// once in strings: Dedup then keeps the table as it is.
//
// The spec keeps copies of the types and the strings; Raw returns the blob
// with a 32-byte header and no layout section. Its pointer size is
// HostPointerSize. An order that cannot append, unlike the standard byte
// orders, is an error.
func NewSpec(order binary.ByteOrder, types []Type, strings []byte) (*Spec, error) {
	if len(types) == 0 {
		types = []Type{{Kind: KindVoid}}
	}
	s := &Spec{
		Header:         Header{Magic: 0xeb9f, Version: 1, HdrLen: builtHdrLen},
		ByteOrder:      order,
		Strings:        append([]byte(nil), strings...),
		stringsDeduped: true,
	}
	s.ptrSz.Store(HostPointerSize)
	s.setTable(cloneTypes(types))
	if len(s.Strings) == 0 {
		s.Strings = []byte{0}
	}
	if err := s.encode(); err != nil {
		return nil, err
	}
	return s, nil
}

// encode rebuilds the raw blob from the header, the types, the layout
// section and the strings: the types right after the header, the layout
// section, if any, unchanged right after the types, and the strings after
// it. It decodes every type first and refreshes each type's ID, info and
// offset and the header offsets and lengths, so the Set methods patch the
// new blob. Header bytes past the string section fields are kept from the
// old blob, which keeps a layout_off without a layout section as it was, as
// libbpf does.
func (s *Spec) encode() error {
	order, ok := s.ByteOrder.(binary.AppendByteOrder)
	if !ok {
		return fmt.Errorf("btf: byte order %v cannot encode", s.ByteOrder)
	}

	s.loadAll()
	hdrLen := max(int(s.Header.HdrLen), minHdrLen)
	size := hdrLen + len(s.layout) + len(s.Strings)
	for i := 1; i < len(s.types); i++ {
		size += typeLen(s.cached(i))
	}

	// The types are written straight into the blob, sized once for all of
	// it, after its header.
	raw := make([]byte, hdrLen, size)
	if len(s.raw) >= hdrLen {
		copy(raw[minHdrLen:], s.raw[minHdrLen:hdrLen])
	}
	for i := 1; i < len(s.types); i++ {
		t := s.cached(i)
		t.ID = uint32(i)
		t.Info = infoWord(t)
		t.Vlen = vlenOf(t)
		t.rawOff = uint32(len(raw) - hdrLen)
		raw = AppendType(raw, t, order)
	}
	typesLen := len(raw) - hdrLen

	s.Header.HdrLen = uint32(hdrLen)
	s.Header.TypeOff = 0
	s.Header.TypeLen = uint32(typesLen)
	if s.layout != nil {
		s.Header.LayoutOff = uint32(typesLen)
		s.Header.LayoutLen = uint32(len(s.layout))
	}
	s.Header.StrOff = uint32(typesLen + len(s.layout))
	s.Header.StrLen = uint32(len(s.Strings))

	h, put := s.Header, s.ByteOrder
	put.PutUint16(raw[0:], h.Magic)
	raw[2], raw[3] = h.Version, h.Flags
	put.PutUint32(raw[4:], h.HdrLen)
	put.PutUint32(raw[8:], h.TypeOff)
	put.PutUint32(raw[12:], h.TypeLen)
	put.PutUint32(raw[16:], h.StrOff)
	put.PutUint32(raw[20:], h.StrLen)
	if hdrLen >= builtHdrLen {
		put.PutUint32(raw[hdrLayoutOff:], h.LayoutOff)
		put.PutUint32(raw[hdrLayoutLen:], h.LayoutLen)
	}

	raw = append(append(raw, s.layout...), s.Strings...)
	s.raw = raw
	s.typeStart = hdrLen
	s.offs = nil
	if s.layout != nil {
		s.layout = raw[hdrLen+typesLen : hdrLen+typesLen+len(s.layout)]
	}
	// The table's bytes are the same, so strs stays current.
	s.Strings = raw[hdrLen+typesLen+len(s.layout):]
	return nil
}

// Parse validates and indexes a BTF blob. order is the byte order of the
// ELF object that contains the blob. A kind layout section is kept as it
// is, and Raw and every rebuilt blob carry it; its entries size the records
// of a kind the parser does not model, kind 0 and the kinds past KindMax,
// as libbpf's btf_type_size_unknown does. The types are decoded when they
// are asked for; every check below runs before Parse returns.
//
// Parse returns an error for a bad magic, an unsupported version, truncated
// type records or an order that is neither little- nor big-endian, and an
// error wrapping EINVAL for what libbpf refuses when it creates a BTF:
// sections outside the blob, types that overlap the strings or are not
// 4-byte aligned, a string section that is empty, does not end with a NUL
// or does not start with one, a layout section that is not 4-byte aligned,
// overlaps the types or the strings or holds a partial entry, a record of a
// kind without a layout entry or whose entry sizes are not multiples of 4,
// such a record in a blob of the other byte order than the host's, which
// libbpf cannot byte-swap, a name offset outside the string table, a type
// that refers to a type ID past the table and a FUNC that does not refer to
// a FUNC_PROTO. The errors for names and references carry libbpf's
// message.
func Parse(data []byte, order binary.ByteOrder) (*Spec, error) {
	return parseSpec(data, order, nil)
}

// parseSpec parses data as Parse does, or as split BTF on top of base when
// base is not nil, as libbpf's btf_new does: the header, the string
// section, the layout section, the type records and the sanity check, in
// that order. A split spec may have an empty string section, and sizes its
// records from its base's layout section when it has none of its own.
func parseSpec(data []byte, order binary.ByteOrder, base *Spec) (*Spec, error) {
	data = append([]byte(nil), data...)
	hdr, sec, err := parseHeader(data, order)
	if err != nil {
		return nil, err
	}
	strs := data[sec.strStart:sec.strEnd]
	if err := checkStrSec(strs, base != nil); err != nil {
		return nil, err
	}
	layout := sec.layout(data)
	entries, err := parseLayoutSec(layout, order)
	if err != nil {
		return nil, err
	}

	s := &Spec{
		Header:        hdr,
		ByteOrder:     order,
		Strings:       strs,
		raw:           data,
		typeStart:     sec.typeStart,
		layout:        layout,
		layoutEntries: entries,
	}
	firstID := uint32(1)
	if base != nil {
		s.mergedSplit = true
		s.base = base
		s.startID = uint32(len(base.types))
		s.startStrOff = uint32(len(base.Strings))
		firstID = s.startID
	} else {
		s.stringsDeduped = hdr.StrLen <= 1
	}
	if err := s.indexTypes(data[sec.typeStart:sec.typeEnd], firstID); err != nil {
		return nil, err
	}
	if err := s.sanityCheck(); err != nil {
		return nil, err
	}
	return s, nil
}

// kindLayout returns the kind layout entries that size the spec's records
// of a kind it does not model: its own, or, for a split spec without a
// layout section, its base's, as libbpf's btf_type_size_unknown falls back
// to the base BTF's.
func (s *Spec) kindLayout() []layoutEntry {
	if s.layout == nil && s.base != nil {
		return s.base.layoutEntries
	}
	return s.layoutEntries
}

// btfSections are the byte ranges of the type, layout and string sections
// in a BTF blob. The layout range is empty without a layout section.
type btfSections struct {
	typeStart, typeEnd     int
	layoutStart, layoutEnd int
	strStart, strEnd       int
}

// layout returns the layout section of data, or nil.
func (sec btfSections) layout(data []byte) []byte {
	if sec.layoutStart == sec.layoutEnd {
		return nil
	}
	return data[sec.layoutStart:sec.layoutEnd]
}

// parseHeader decodes and checks the BTF header of data and returns it with
// the bounds of the type, layout and string sections. The layout fields are
// read from a header of 32 bytes or more. The version and flags are kept but
// not checked, as libbpf's btf_parse_hdr does not check them.
func parseHeader(data []byte, order binary.ByteOrder) (Header, btfSections, error) {
	if len(data) < minHdrLen {
		return Header{}, btfSections{}, fmt.Errorf("btf: header too short: %d bytes: %w", len(data), syscall.EINVAL)
	}
	hdr := Header{
		Magic:   order.Uint16(data[0:]),
		Version: data[2],
		Flags:   data[3],
		HdrLen:  order.Uint32(data[4:]),
		TypeOff: order.Uint32(data[8:]),
		TypeLen: order.Uint32(data[12:]),
		StrOff:  order.Uint32(data[16:]),
		StrLen:  order.Uint32(data[20:]),
	}
	if hdr.Magic != 0xeb9f {
		return Header{}, btfSections{}, fmt.Errorf("btf: bad magic 0x%x", hdr.Magic)
	}
	if hdr.HdrLen < minHdrLen || uint64(hdr.HdrLen) > uint64(len(data)) {
		return Header{}, btfSections{}, fmt.Errorf("btf: bad header length %d: %w", hdr.HdrLen, syscall.EINVAL)
	}
	if hdr.HdrLen >= builtHdrLen {
		hdr.LayoutOff = order.Uint32(data[hdrLayoutOff:])
		hdr.LayoutLen = order.Uint32(data[hdrLayoutLen:])
	}
	if err := checkSections(hdr, len(data)); err != nil {
		return Header{}, btfSections{}, err
	}

	start := int(hdr.HdrLen)
	sec := btfSections{
		typeStart: start + int(hdr.TypeOff),
		typeEnd:   start + int(hdr.TypeOff) + int(hdr.TypeLen),
		strStart:  start + int(hdr.StrOff),
		strEnd:    start + int(hdr.StrOff) + int(hdr.StrLen),
	}
	if hdr.LayoutLen != 0 {
		sec.layoutStart = start + int(hdr.LayoutOff)
		sec.layoutEnd = sec.layoutStart + int(hdr.LayoutLen)
	}
	return hdr, sec, nil
}

// Raw returns the BTF bytes owned by the spec. Pass it to BPF_BTF_LOAD after
// FixupDatasecSizes; the caller must not modify the slice. A split spec from
// ParseSplit returns nil: its blob only serves to decode its own types, and
// the setters, which patch the blob Raw returns, refuse to change it, but
// for SetDatasecSize, which patches the split spec's own blob.
func (s *Spec) Raw() []byte {
	if s.base != nil {
		return nil
	}
	return s.raw
}

// RawData returns the blob the spec holds, as libbpf's btf__raw_data does,
// for every spec, a split spec's included, in the spec's byte order: the
// copy Parse or ParseSplit made, with what FixupDatasecSizes and the
// setters patched in place, or the blob the last rebuild wrote, after Dedup
// or a type added to a parsed spec, or the one NewSpec built. It is the
// spec's own slice, not a copy, and the caller must not modify it; a later
// rebuild replaces it rather than changing it. A split spec's blob holds
// only its own types and strings, with type IDs and string offsets that
// continue its base's, so it is not loadable alone. A spec from MergeSplit
// holds no blob and returns nil.
func (s *Spec) RawData() []byte {
	return s.raw
}

// FixupDatasecSizes patches every DATASEC size to the matching ELF section
// size and updates the parsed types.
//
// The kernel rejects a DATASEC with size 0, while clang emits the section
// variables with a zero size in the BTF. libbpf applies the same fixup before
// loading BTF. The extern DATASECs .kconfig and .ksyms are skipped. Pass the
// result of Raw to BPF_BTF_LOAD.
func (s *Spec) FixupDatasecSizes(sectionSizes map[string]uint32) error {
	for i := 1; i < len(s.types); i++ {
		if s.kindAt(i) != KindDatasec {
			continue
		}
		t := s.typeAt(i)
		if isExternDatasec(t.Name) {
			continue
		}
		size, ok := sectionSizes[t.Name]
		if !ok || size == 0 || t.SizeOrType == size {
			continue
		}
		if err := s.SetDatasecSize(t.ID, size); err != nil {
			return err
		}
	}
	return nil
}

// FixupDatasecOffsets writes the DATASEC variable offsets from the ELF
// symbol values, matching libbpf's btf_fixup_datasec. A variable whose offset
// is already nonzero is left alone, because a statically linked object
// carries the final offsets.
//
// offsets maps an ELF symbol name to its value. Static and extern variables
// and the extern DATASECs .kconfig and .ksyms are skipped; a global variable
// without a symbol is an error.
func (s *Spec) FixupDatasecOffsets(offsets map[string]uint32) error {
	for i := 1; i < len(s.types); i++ {
		if s.kindAt(i) != KindDatasec {
			continue
		}
		t := s.typeAt(i)
		if isExternDatasec(t.Name) {
			continue
		}
		for j := range t.DataSec {
			vsi := &t.DataSec[j]
			if vsi.Offset != 0 {
				continue
			}

			varType, err := s.TypeByID(vsi.Type)
			if err != nil {
				return err
			}
			if varType.Kind != KindVar || varType.Var == nil {
				return fmt.Errorf("btf: datasec %s: member %d is not a VAR", t.Name, j)
			}
			if varType.Var.Linkage == VarStatic || varType.Var.Linkage == VarGlobalExtern {
				continue
			}

			value, ok := offsets[varType.Name]
			if !ok {
				return fmt.Errorf("btf: datasec %s: no ELF symbol for %s", t.Name, varType.Name)
			}
			if err := s.SetDatasecVarOffset(t.ID, j, value); err != nil {
				return err
			}
		}
	}
	return nil
}

// FixupDatasecHiddenVars marks the global DATASEC variables named in hidden as
// static, in both the raw blob and the parsed types. The caller passes the
// variables whose ELF symbol has hidden or internal visibility; such a variable
// is not visible outside the object, so the loader treats it like a static
// one. Static and extern variables and the extern DATASECs are left alone.
func (s *Spec) FixupDatasecHiddenVars(hidden map[string]bool) error {
	for i := 1; i < len(s.types); i++ {
		if s.kindAt(i) != KindDatasec {
			continue
		}
		t := s.typeAt(i)
		if isExternDatasec(t.Name) {
			continue
		}
		for j := range t.DataSec {
			varType, err := s.TypeByID(t.DataSec[j].Type)
			if err != nil {
				return err
			}
			if varType.Kind != KindVar || varType.Var == nil {
				return fmt.Errorf("btf: datasec %s: member %d is not a VAR", t.Name, j)
			}
			if varType.Var.Linkage == VarStatic || varType.Var.Linkage == VarGlobalExtern {
				continue
			}
			if !hidden[varType.Name] {
				continue
			}
			if err := s.SetVarLinkage(varType.ID, VarStatic); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetVarLinkage writes linkage into the VAR type id, in both the raw blob and
// the parsed type. It returns an error when id is not a VAR.
func (s *Spec) SetVarLinkage(id uint32, linkage uint32) error {
	t, err := s.TypeByID(id)
	if err != nil {
		return err
	}
	if t.Kind != KindVar || t.Var == nil {
		return fmt.Errorf("btf: type %d is %v, not a VAR", id, t.Kind)
	}
	raw, off := s.Raw(), s.typeStart+int(t.rawOff)+12
	if off+4 > len(raw) {
		return fmt.Errorf("btf: var %s: linkage field out of bounds", t.Name)
	}
	s.ByteOrder.PutUint32(raw[off:], linkage)
	t.Var.Linkage = linkage
	return nil
}

// SortDatasecVars orders each DATASEC's variables by their offset, as libbpf
// does before BPF_BTF_LOAD. The kernel requires the offsets to be ascending.
func (s *Spec) SortDatasecVars() error {
	for i := 1; i < len(s.types); i++ {
		if s.kindAt(i) != KindDatasec {
			continue
		}
		t := s.typeAt(i)
		if len(t.DataSec) < 2 {
			continue
		}

		sorted := append([]VarSecInfo(nil), t.DataSec...)
		sort.SliceStable(sorted, func(a, b int) bool {
			return sorted[a].Offset < sorted[b].Offset
		})

		raw := s.Raw()
		for j := range sorted {
			off := s.typeStart + int(t.rawOff) + 12 + j*12
			if off+12 > len(raw) {
				return fmt.Errorf("btf: datasec %s: variable %d out of bounds", t.Name, j)
			}
			s.ByteOrder.PutUint32(raw[off:], sorted[j].Type)
			s.ByteOrder.PutUint32(raw[off+4:], sorted[j].Offset)
			s.ByteOrder.PutUint32(raw[off+8:], sorted[j].Size)
		}
		t.DataSec = sorted
	}
	return nil
}

// SetDatasecSize writes size into the DATASEC type id, in both the raw blob
// and the parsed type. It returns an error when id is not a DATASEC. A split
// spec has the DATASEC of its own blob patched, so FixupDatasecSizes works
// on the split .BTF of an ELF object with a .BTF.base; a base DATASEC is
// refused, as its record is not in that blob.
func (s *Spec) SetDatasecSize(id uint32, size uint32) error {
	t, err := s.datasec(id)
	if err != nil {
		return err
	}
	if s.base != nil && id < s.startID {
		return fmt.Errorf("btf: datasec %s: type %d is in the base BTF", t.Name, id)
	}
	raw, off := s.raw, s.typeStart+int(t.rawOff)+8
	if off+4 > len(raw) {
		return fmt.Errorf("btf: datasec %s: size field out of bounds", t.Name)
	}
	s.ByteOrder.PutUint32(raw[off:], size)
	t.SizeOrType = size
	return nil
}

// SetDatasecVarOffset writes offset into member j of the DATASEC type id, in
// both the raw blob and the parsed type. It returns an error when id is not a
// DATASEC or j is not one of its members.
func (s *Spec) SetDatasecVarOffset(id uint32, j int, offset uint32) error {
	t, err := s.datasec(id)
	if err != nil {
		return err
	}
	if j < 0 || j >= len(t.DataSec) {
		return fmt.Errorf("btf: datasec %s: member %d out of range", t.Name, j)
	}
	raw, off := s.Raw(), s.typeStart+int(t.rawOff)+12+j*12+4
	if off+4 > len(raw) {
		return fmt.Errorf("btf: datasec %s: offset field out of bounds", t.Name)
	}
	s.ByteOrder.PutUint32(raw[off:], offset)
	t.DataSec[j].Offset = offset
	return nil
}

// datasec returns the DATASEC type with id.
func (s *Spec) datasec(id uint32) (*Type, error) {
	t, err := s.TypeByID(id)
	if err != nil {
		return nil, err
	}
	if t.Kind != KindDatasec {
		return nil, fmt.Errorf("btf: type %d is %v, not a DATASEC", id, t.Kind)
	}
	return t, nil
}

// Find returns the first type with the given name and kind, or nil. Names are
// compared exactly; an empty name matches only empty names. A split spec
// searches only its own types, not its base. Only the type found is
// decoded.
func (s *Spec) Find(name string, kind Kind) *Type {
	for i := 1; i < len(s.types); i++ {
		if s.kindAt(i) == kind && s.nameAt(i) == name {
			return s.typeAt(i)
		}
	}
	return nil
}

// Member returns the named member of a struct or union, or nil. It is a
// convenience for the map definition parser.
func (s *Spec) Member(t *Type, name string) *Member {
	if t == nil {
		return nil
	}
	for i := range t.Members {
		if t.Members[i].Name == name {
			return &t.Members[i]
		}
	}
	return nil
}
