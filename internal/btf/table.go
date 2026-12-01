// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original BTF type table
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf_parse_type_sec, btf_add_type_idx_entry, btf__type_by_id, btf__type_cnt, btf__name_by_offset, btf__str_by_offset, btf__new_empty, btf__add_type

package btf

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync/atomic"
)

// hostSwap is swapOf of the host's byte order. A blob whose swap differs is
// in the other byte order, which libbpf byte-swaps as it parses it.
var hostSwap, _ = swapOf(binary.NativeEndian)

// indexTypes walks the type records of typeData, the type section of s.raw,
// checks that each one is whole and of a kind the parser models or the kind
// layout section sizes, and records where each starts. The first record is
// type firstID. The types are not decoded: the table holds the void
// placeholder and, for every record, an entry that typeAt fills on first
// use.
func (s *Spec) indexTypes(typeData []byte, firstID uint32) error {
	swap, err := swapOf(s.ByteOrder)
	if err != nil {
		return err
	}
	s.swap = swap
	layout, swapped := s.kindLayout(), swap != hostSwap

	// A record takes at least 12 bytes and those of a kernel BTF about
	// 26 on average, so 16 bytes a record rarely grows the slice.
	offs := make([]uint32, 1, len(typeData)/16+1)
	for pos := 0; pos < len(typeData); {
		size, err := recordLen(record{b: typeData[pos:], swap: swap}, firstID+uint32(len(offs)-1), layout, swapped)
		if err != nil {
			return err
		}
		offs = append(offs, uint32(pos))
		pos += size
	}
	s.offs = offs
	s.types = make([]atomic.Pointer[Type], len(offs))
	s.types[0].Store(&Type{Kind: KindVoid})
	return nil
}

// cached returns the type at index i of s.types, or nil when it has not
// been decoded.
func (s *Spec) cached(i int) *Type {
	return s.types[i].Load()
}

// setTable makes types the spec's types, by index.
func (s *Spec) setTable(types []*Type) {
	s.types = make([]atomic.Pointer[Type], len(types))
	for i, t := range types {
		s.types[i].Store(t)
	}
}

// appendType adds t to the end of the spec's types.
func (s *Spec) appendType(t *Type) {
	s.types = append(s.types, atomic.Pointer[Type]{})
	s.types[len(s.types)-1].Store(t)
}

// idOf returns the type ID of the type at index i of s.types.
func (s *Spec) idOf(i int) uint32 {
	if s.base != nil && i > 0 {
		return s.startID + uint32(i) - 1
	}
	return uint32(i)
}

// recordAt returns the record in s.raw of the type at index i, which
// typeAt has not decoded. It ends where the record does: at the start of
// the next one, or at the end of the type section for the last.
func (s *Spec) recordAt(i int) record {
	end := int(s.Header.TypeLen)
	if i+1 < len(s.offs) {
		end = int(s.offs[i+1])
	}
	return record{b: s.raw[s.typeStart+int(s.offs[i]) : s.typeStart+end], swap: s.swap}
}

// typeAt returns the type at index i of s.types, decoding it from its
// record with its names on first use. Every later call returns the same
// *Type, so a change to it is seen by every caller: of two goroutines that
// decode a type at once, both return the one stored first.
func (s *Spec) typeAt(i int) *Type {
	if t := s.cached(i); t != nil {
		return t
	}
	t := new(Type)
	s.decodeAt(i, t, nil)
	if !s.types[i].CompareAndSwap(nil, t) {
		t = s.cached(i)
	}
	return t
}

// decodeAt decodes the type at index i into t, with its payload from
// blocks, which may be nil, and resolves its names.
func (s *Spec) decodeAt(i int, t *Type, blocks *payloadBlocks) {
	*t = decodeType(s.recordAt(i), s.idOf(i), blocks)
	t.rawOff = s.offs[i]
	s.resolveNames(t)
}

// loadAll decodes every type typeAt has not decoded yet, in one block with
// their payloads in a few more, for the walks that read, change or rebuild
// every type.
func (s *Spec) loadAll() {
	missing := 0
	var count payloadCount
	for i := range s.types {
		if s.cached(i) == nil {
			missing++
			count.add(s.recordAt(i))
		}
	}
	if missing == 0 {
		return
	}
	block := make([]Type, missing)
	blocks := newPayloadBlocks(count)
	for i := range s.types {
		if s.cached(i) != nil {
			continue
		}
		t := &block[0]
		block = block[1:]
		s.decodeAt(i, t, blocks)
		s.types[i].CompareAndSwap(nil, t)
	}
}

// kindAt returns the kind of the type at index i, without decoding it.
func (s *Spec) kindAt(i int) Kind {
	if t := s.cached(i); t != nil {
		return t.Kind
	}
	return s.recordAt(i).kind()
}

// nameAt returns the name of the type at index i, without decoding it.
func (s *Spec) nameAt(i int) string {
	if t := s.cached(i); t != nil {
		return t.Name
	}
	return s.name(s.recordAt(i).nameOff())
}

// resolveNames fills the names of t, a type decoded from a record whose
// name offsets the parse checked, from the string table.
func (s *Spec) resolveNames(t *Type) {
	t.Name = s.name(t.NameOff)
	for i := range t.Members {
		t.Members[i].Name = s.name(t.Members[i].NameOff)
	}
	for i := range t.Enums {
		t.Enums[i].Name = s.name(t.Enums[i].NameOff)
	}
	for i := range t.Enum64s {
		t.Enum64s[i].Name = s.name(t.Enum64s[i].NameOff)
	}
	for i := range t.Params {
		t.Params[i].Name = s.name(t.Params[i].NameOff)
	}
}

// name returns the string at off, which the parse checked, or "" for an
// offset that String refuses.
func (s *Spec) name(off uint32) string {
	str, _ := s.String(off)
	return str
}

// String returns the NUL-terminated string at off. Offset 0 is the empty
// string; an out-of-range or unterminated string is an error. In a split
// spec an offset below the base string table's length is a base string.
// The string shares its memory with the spec's copy of the table.
func (s *Spec) String(off uint32) (string, error) {
	if s.base != nil {
		if off < s.startStrOff {
			return s.base.String(off)
		}
		return stringAt(s.strTable(), off-s.startStrOff)
	}
	if off == 0 {
		return "", nil
	}
	return stringAt(s.strTable(), off)
}

// strTable returns Strings as one string, copied on first use and after
// the table changes, so that names are cut from it instead of each being
// copied. Of two goroutines that copy it at once, both return the copy
// stored first.
func (s *Spec) strTable() string {
	if strs := s.strs.Load(); strs != nil {
		return *strs
	}
	strs := string(s.Strings)
	s.strs.CompareAndSwap(nil, &strs)
	return *s.strs.Load()
}

// setStrings replaces the string table.
func (s *Spec) setStrings(strs []byte) {
	s.Strings = strs
	s.strs.Store(nil)
}

// stringAt returns the NUL-terminated string at off in the string table
// strs.
func stringAt(strs string, off uint32) (string, error) {
	if int(off) >= len(strs) {
		return "", fmt.Errorf("btf: string offset %d out of range", off)
	}
	str := strs[off:]
	i := strings.IndexByte(str, 0)
	if i < 0 {
		return "", fmt.Errorf("btf: unterminated string at %d", off)
	}
	return str[:i], nil
}

// NumTypes returns the number of types the spec owns, the void placeholder
// included: TypeCnt, less a split spec's base types.
func (s *Spec) NumTypes() int {
	return len(s.types)
}

// TypeCnt returns the number of type IDs the spec resolves: the void type,
// a split spec's base types and the types it owns.
func (s *Spec) TypeCnt() uint32 {
	if s.base != nil {
		return s.startID + uint32(len(s.types)-1)
	}
	return uint32(len(s.types))
}

// TypeByID returns the type with id. ID 0 is the void placeholder; an
// out-of-range ID is an error. In a split spec an ID below StartID is a base
// type. The first call for a type decodes it from the blob; every call
// returns the same *Type.
func (s *Spec) TypeByID(id uint32) (*Type, error) {
	if s.base != nil {
		if id < s.startID {
			return s.base.TypeByID(id)
		}
		id = id - s.startID + 1
	}
	if id >= uint32(len(s.types)) {
		return nil, fmt.Errorf("btf: type id %d out of range", id)
	}
	return s.typeAt(int(id)), nil
}

// Type returns the type with id, as TypeByID does, or nil when id is not
// below TypeCnt. It is for walks over the IDs from 1 to TypeCnt.
func (s *Spec) Type(id uint32) *Type {
	owner, i, ok := s.own(id)
	if !ok {
		return nil
	}
	return owner.typeAt(i)
}

// own returns the index in s.types of type id, and false when id is not
// below TypeCnt. A split spec's base types are looked up in base.
func (s *Spec) own(id uint32) (*Spec, int, bool) {
	if s.base != nil {
		if id < s.startID {
			return s.base.own(id)
		}
		id = id - s.startID + 1
	}
	if id >= uint32(len(s.types)) {
		return nil, 0, false
	}
	return s, int(id), true
}

// TypeKind returns the kind of type id without decoding the type, or
// KindVoid when id is not below TypeCnt. Walks that look for a kind use it
// to decode only the types they keep.
func (s *Spec) TypeKind(id uint32) Kind {
	owner, i, ok := s.own(id)
	if !ok {
		return KindVoid
	}
	return owner.kindAt(i)
}

// TypeName returns the name of type id without decoding the type, or ""
// when id is not below TypeCnt.
func (s *Spec) TypeName(id uint32) string {
	owner, i, ok := s.own(id)
	if !ok {
		return ""
	}
	return owner.nameAt(i)
}

// typeRefs appends to refs the type IDs that type id, which is below
// TypeCnt, refers to, in the order Type.VisitTypeIDs gives them, and
// returns them with the type's kind, without decoding the type.
func (s *Spec) typeRefs(refs []uint32, id uint32) ([]uint32, Kind) {
	owner, i, ok := s.own(id)
	if !ok {
		return refs, KindVoid
	}
	if t := owner.cached(i); t != nil {
		_ = t.VisitTypeIDs(func(ref *uint32) error {
			refs = append(refs, *ref)
			return nil
		})
		return refs, t.Kind
	}
	return appendRecordTypeIDs(refs, owner.recordAt(i))
}

// WalkRefs calls fn with the ID and kind of every type from ID first to
// the last and the type IDs it refers to, in the order Type.VisitTypeIDs
// gives them, without decoding any type. refs is reused from one call to
// the next. The first error fn returns ends the walk and is returned.
func (s *Spec) WalkRefs(first uint32, fn func(id uint32, kind Kind, refs []uint32) error) error {
	var refs []uint32
	for id, n := first, s.TypeCnt(); id < n; id++ {
		var kind Kind
		if s.base == nil && s.cached(int(id)) == nil {
			// The common case, read straight from the record.
			refs, kind = appendRecordTypeIDs(refs[:0], s.recordAt(int(id)))
		} else {
			refs, kind = s.typeRefs(refs[:0], id)
		}
		if err := fn(id, kind, refs); err != nil {
			return err
		}
	}
	return nil
}

// NewEmpty returns a spec with only the void type and no blob or strings,
// in order, for a caller that adds types one at a time with Append and
// encodes them with NewSpec once they are complete, as a linker does. Raw
// returns nil and the Set methods fail, as there is no blob to patch. Its
// pointer size is HostPointerSize.
func NewEmpty(order binary.ByteOrder) *Spec {
	s := &Spec{ByteOrder: order}
	s.ptrSz.Store(HostPointerSize)
	s.setTable([]*Type{{Kind: KindVoid}})
	return s
}

// Append adds t to a spec from NewEmpty with the next type ID, which it
// returns. The spec keeps t as it is: its names are not looked up in the
// string table and no blob is rebuilt.
func (s *Spec) Append(t Type) uint32 {
	t.ID = uint32(len(s.types))
	s.appendType(&t)
	return t.ID
}

// Copy returns a spec like NewEmpty's with s's types, shared, its own list
// of them, so types appended to one do not show in the other, and s's
// pointer size.
func (s *Spec) Copy() *Spec {
	c := NewEmpty(s.ByteOrder)
	c.ptrSz.Store(s.ptrSz.Load())
	c.setTable(s.typeList())
	return c
}

// typeList returns the types the spec owns, decoding every one.
func (s *Spec) typeList() []*Type {
	s.loadAll()
	types := make([]*Type, len(s.types))
	for i := range s.types {
		types[i] = s.cached(i)
	}
	return types
}

// AllTypes returns every type the spec owns as a value, in index order,
// the void placeholder first, as NewSpec takes them. The values share their
// payload slices with the spec's types. It decodes every type.
func (s *Spec) AllTypes() []Type {
	list := s.typeList()
	types := make([]Type, len(list))
	for i, t := range list {
		types[i] = *t
	}
	return types
}

// cloneTypes returns deep copies of types, as the table of a built spec.
func cloneTypes(types []Type) []*Type {
	block := make([]Type, len(types))
	table := make([]*Type, len(types))
	for i := range types {
		block[i] = types[i].Clone()
		table[i] = &block[i]
	}
	return table
}
