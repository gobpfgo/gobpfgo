// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original BTF record reader
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf_type_size, btf_parse_type_sec, btf_bswap_type_rest, btf_kind, btf_vlen, btf_kflag, btf_field_iter_init, btf_field_iter_next, BTF_INFO_KIND, BTF_INFO_VLEN

package btf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"syscall"
)

// recordHdrLen is the size of struct btf_type, the header of every type
// record.
const recordHdrLen = 12

// record is the wire record of one type in a blob: the 12-byte header and
// the payload of its kind. Its words are read in the blob's byte order, so a
// walk over the types reads the blob without making a Type.
type record struct {
	b []byte
	// swap is set for a big-endian blob, whose words are read
	// little-endian and then byte-swapped.
	swap bool
}

// word returns the 32-bit word at byte off of the record. It reads the
// bytes without an interface call, which a walk over every record of a
// kernel BTF would pay for each word.
func (r record) word(off int) uint32 {
	v := binary.LittleEndian.Uint32(r.b[off:])
	if r.swap {
		v = bits.ReverseBytes32(v)
	}
	return v
}

// header returns the three words of the record header.
func (r record) header() (nameOff, info, sizeOrType uint32) {
	h := (*[recordHdrLen]byte)(r.b[:recordHdrLen])
	nameOff = binary.LittleEndian.Uint32(h[0:4])
	info = binary.LittleEndian.Uint32(h[4:8])
	sizeOrType = binary.LittleEndian.Uint32(h[8:12])
	if r.swap {
		nameOff, info, sizeOrType = bits.ReverseBytes32(nameOff), bits.ReverseBytes32(info), bits.ReverseBytes32(sizeOrType)
	}
	return nameOff, info, sizeOrType
}

func (r record) nameOff() uint32    { return r.word(0) }
func (r record) info() uint32       { return r.word(4) }
func (r record) sizeOrType() uint32 { return r.word(8) }
func (r record) kind() Kind         { return infoKind(r.info()) }
func (r record) vlen() int          { return int(infoVlen(r.info())) }

// swapOf reports whether the words of a blob in order are read
// little-endian and byte-swapped. An order that is neither little- nor
// big-endian is an error.
func swapOf(order binary.ByteOrder) (bool, error) {
	probe := []byte{1, 2, 3, 4}
	switch order.Uint32(probe) {
	case binary.LittleEndian.Uint32(probe):
		return false, nil
	case binary.BigEndian.Uint32(probe):
		return true, nil
	}
	return false, fmt.Errorf("btf: byte order %v is neither little- nor big-endian", order)
}

// Masks of the info word, from BTF_INFO_KIND and BTF_INFO_VLEN: the kind
// in bits 24 to 30, the vlen in bits 0 to 23, and the kind flag in bit 31.
const (
	infoKindMask = 0x7f
	infoVlenMask = 0xffffff
)

// infoKind returns the kind of a type's info word.
func infoKind(info uint32) Kind {
	return Kind((info >> 24) & infoKindMask)
}

// infoVlen returns the vlen of a type's info word.
func infoVlen(info uint32) uint32 {
	return info & infoVlenMask
}

// payloads describes the payload of each kind the parser knows, after the
// record header: a fixed length, the length of each of its vlen entries,
// and what it holds, for the bounds errors. Kind 0 is not known: libbpf's
// btf_type_size sizes a record of kind 0 from the kind layout section, as
// it does one of a kind past KindMax.
var payloads = [...]struct {
	fixed, entry int
	what         string
	known        bool
}{
	KindInt:       {fixed: 4, what: "int payload", known: true},
	KindPtr:       {known: true},
	KindArray:     {fixed: 12, what: "array payload", known: true},
	KindStruct:    {entry: 12, what: "members", known: true},
	KindUnion:     {entry: 12, what: "members", known: true},
	KindEnum:      {entry: 8, what: "enum values", known: true},
	KindFwd:       {known: true},
	KindTypedef:   {known: true},
	KindVolatile:  {known: true},
	KindConst:     {known: true},
	KindRestrict:  {known: true},
	KindFunc:      {known: true},
	KindFuncProto: {entry: 8, what: "params", known: true},
	KindVar:       {fixed: 4, what: "var payload", known: true},
	KindDatasec:   {entry: 12, what: "data section", known: true},
	KindFloat:     {known: true},
	KindDeclTag:   {fixed: 4, what: "decl tag", known: true},
	KindTypeTag:   {known: true},
	KindEnum64:    {entry: 12, what: "enum64 values", known: true},
	KindLocParam:  {fixed: 4, entry: 4, what: "loc param", known: true},
	KindLocProto:  {entry: 4, what: "loc proto params", known: true},
	KindLocSec:    {entry: 12, what: "locs", known: true},
}

// payloadLen returns the payload length of a type of kind with vlen
// entries, after the record header, and what the payload holds, for the
// bounds errors. ok is false for a kind the parser does not know.
func payloadLen(kind Kind, vlen int) (n int, what string, ok bool) {
	if int(kind) >= len(payloads) {
		return 0, "", false
	}
	p := &payloads[kind]
	return p.fixed + p.entry*vlen, p.what, p.known
}

// recordLen returns the length of the type record r, type id, and checks
// that r.b holds it, as libbpf's btf_parse_type_sec does. A record of a
// kind the parser does not model is sized from layout, the kind layout
// section, as btf_type_size_unknown does. swapped is set when the blob is
// not in the host's byte order: libbpf cannot byte-swap the payload of
// such a record, and refuses it once it is sized. A record cut short is an
// error; one libbpf refuses for its kind wraps EINVAL.
func recordLen(r record, id uint32, layout []layoutEntry, swapped bool) (int, error) {
	if len(r.b) < recordHdrLen {
		return 0, fmt.Errorf("btf: type %d: header out of bounds", id)
	}
	info := r.info()
	kind := infoKind(info)
	n, what, ok := payloadLen(kind, int(infoVlen(info)))
	if !ok {
		size, err := sizeUnknown(kind, infoVlen(info), layout)
		if err != nil {
			return 0, err
		}
		if uint64(len(r.b)) < recordHdrLen+size {
			return 0, fmt.Errorf("btf: type %d: %v payload out of bounds", id, kind)
		}
		if swapped {
			return 0, fmt.Errorf("btf: unsupported BTF_KIND:%d: %w", kind, syscall.EINVAL)
		}
		return recordHdrLen + int(size), nil
	}
	if len(r.b) < recordHdrLen+n {
		return 0, fmt.Errorf("btf: type %d: %s out of bounds", id, what)
	}
	return recordHdrLen + n, nil
}

// isRawKind reports whether a type of kind keeps its payload as raw bytes:
// kind 0 and the kinds past KindMax, which the kind layout section sizes.
func isRawKind(kind Kind) bool {
	return kind == KindVoid || kind > KindMax
}

// payloadBlocks holds the payloads of the types loadAll decodes together,
// carved in type order out of one block a payload kind, so that decoding
// every type of a kernel BTF takes a few allocations instead of one or more
// a type. It covers the members, parameters, enum values and array
// payloads, which most types have; the other kinds allocate their own.
// Each slice is cut with its capacity at its length, so an append to it
// copies it instead of writing over the next type's payload.
type payloadBlocks struct {
	members []Member
	params  []Param
	enums   []Enum
	arrays  []Array
}

// payloadCount counts the payload entries of the records loadAll decodes,
// to size its payloadBlocks.
type payloadCount struct {
	members, params, enums, arrays int
}

// add counts the payload entries of record r.
func (c *payloadCount) add(r record) {
	switch r.kind() {
	case KindStruct, KindUnion:
		c.members += r.vlen()
	case KindFuncProto:
		c.params += r.vlen()
	case KindEnum:
		c.enums += r.vlen()
	case KindArray:
		c.arrays++
	}
}

// newPayloadBlocks returns blocks sized for the payload entries c counted.
func newPayloadBlocks(c payloadCount) *payloadBlocks {
	return &payloadBlocks{
		members: make([]Member, c.members),
		params:  make([]Param, c.params),
		enums:   make([]Enum, c.enums),
		arrays:  make([]Array, c.arrays),
	}
}

// takeMembers returns n members from the block, or new ones when b is nil
// or short. Zero members are an empty slice, not nil.
func (b *payloadBlocks) takeMembers(n int) []Member {
	if b == nil || n == 0 || len(b.members) < n {
		return make([]Member, n)
	}
	m := b.members[:n:n]
	b.members = b.members[n:]
	return m
}

// takeParams returns n parameters, as takeMembers returns members.
func (b *payloadBlocks) takeParams(n int) []Param {
	if b == nil || n == 0 || len(b.params) < n {
		return make([]Param, n)
	}
	p := b.params[:n:n]
	b.params = b.params[n:]
	return p
}

// takeEnums returns n enum values, as takeMembers returns members.
func (b *payloadBlocks) takeEnums(n int) []Enum {
	if b == nil || n == 0 || len(b.enums) < n {
		return make([]Enum, n)
	}
	e := b.enums[:n:n]
	b.enums = b.enums[n:]
	return e
}

// takeArray returns an array payload from the block, or a new one when b
// is nil or empty.
func (b *payloadBlocks) takeArray() *Array {
	if b == nil || len(b.arrays) == 0 {
		return new(Array)
	}
	a := &b.arrays[0]
	b.arrays = b.arrays[1:]
	return a
}

// decodeType returns type id from its record r, which recordLen has
// checked and which ends where the record does, with every field but the
// names and rawOff. A struct, union, enum, enum64, prototype, data section,
// LOC_PROTO or LOCSEC gets a payload slice of vlen entries, empty but not
// nil for vlen 0, and so do a LOC_PARAM's values. A type of kind 0 or past
// KindMax gets a copy of the bytes after its header in Raw, nil when there
// are none. The payloads come from b, which may be nil.
func decodeType(r record, id uint32, b *payloadBlocks) Type {
	t := Type{
		ID:         id,
		NameOff:    r.nameOff(),
		Info:       r.info(),
		SizeOrType: r.sizeOrType(),
	}
	t.Kind = infoKind(t.Info)
	t.KindFlag = t.Info>>31 != 0
	t.Vlen = infoVlen(t.Info)

	const p = recordHdrLen
	switch t.Kind {
	case KindInt:
		t.Int = &Int{Encoding: r.word(p)}
	case KindArray:
		t.Array = b.takeArray()
		*t.Array = Array{Type: r.word(p), IndexType: r.word(p + 4), Nelems: r.word(p + 8)}
	case KindStruct, KindUnion:
		t.Members = decodeMembers(r, b.takeMembers(int(t.Vlen)), t.KindFlag)
	case KindEnum:
		t.Enums = b.takeEnums(int(t.Vlen))
		for i := range t.Enums {
			t.Enums[i] = Enum{NameOff: r.word(p + 8*i), Value: int32(r.word(p + 8*i + 4))}
		}
	case KindFuncProto:
		t.Params = b.takeParams(int(t.Vlen))
		for i := range t.Params {
			t.Params[i] = Param{NameOff: r.word(p + 8*i), Type: r.word(p + 8*i + 4)}
		}
	case KindVar:
		t.Var = &Var{Linkage: r.word(p)}
	case KindDatasec:
		t.DataSec = make([]VarSecInfo, t.Vlen)
		for i := range t.DataSec {
			off := p + 12*i
			t.DataSec[i] = VarSecInfo{Type: r.word(off), Offset: r.word(off + 4), Size: r.word(off + 8)}
		}
	case KindDeclTag:
		t.DeclTag = &DeclTag{ComponentIdx: int32(r.word(p))}
	case KindEnum64:
		t.Enum64s = make([]Enum64, t.Vlen)
		for i := range t.Enum64s {
			off := p + 12*i
			lo, hi := r.word(off+4), r.word(off+8)
			t.Enum64s[i] = Enum64{NameOff: r.word(off), Value: uint64(hi)<<32 | uint64(lo)}
		}
	case KindLocParam:
		values := make([]uint32, t.Vlen)
		for i := range values {
			values[i] = r.word(p + 4 + 4*i)
		}
		t.LocParam = &LocParam{Flags: r.word(p), Values: values}
	case KindLocProto:
		t.LocProto = make([]uint32, t.Vlen)
		for i := range t.LocProto {
			t.LocProto[i] = r.word(p + 4*i)
		}
	case KindLocSec:
		t.LocSec = make([]Loc, t.Vlen)
		for i := range t.LocSec {
			off := p + 12*i
			t.LocSec[i] = Loc{Func: r.word(off), LocProto: r.word(off + 4), Offset: r.word(off + 8)}
		}
	default:
		if isRawKind(t.Kind) && len(r.b) > p {
			t.Raw = bytes.Clone(r.b[p:])
		}
	}
	return t
}

// decodeMembers fills members, one for each member of a struct or union
// record r, and returns them. With the kind flag, a member's offset word
// holds the bitfield size in its top 8 bits and the bit offset in the rest.
func decodeMembers(r record, members []Member, kindFlag bool) []Member {
	for i := range members {
		off := recordHdrLen + 12*i
		m := &members[i]
		m.NameOff = r.word(off)
		m.Type = r.word(off + 4)
		m.Offset = r.word(off + 8)
		if kindFlag {
			m.BitfieldSize = uint8(m.Offset >> 24)
			m.Offset &= 0xffffff
		}
	}
	return members
}

// appendRecordTypeIDs appends to refs every type ID of the record r, in the
// order Type.VisitTypeIDs gives them, and returns them with r's kind.
func appendRecordTypeIDs(refs []uint32, r record) ([]uint32, Kind) {
	_, info, sizeOrType := r.header()
	kind, vlen := infoKind(info), int(infoVlen(info))
	switch kind {
	case KindFwd, KindPtr, KindTypedef, KindVolatile, KindConst, KindRestrict,
		KindFunc, KindVar, KindTypeTag, KindDeclTag:
		refs = append(refs, sizeOrType)
	case KindArray:
		refs = append(refs, r.word(recordHdrLen), r.word(recordHdrLen+4))
	case KindStruct, KindUnion:
		refs = r.appendEntryWords(refs, vlen, 12, 4)
	case KindFuncProto:
		refs = append(refs, sizeOrType)
		refs = r.appendEntryWords(refs, vlen, 8, 4)
	case KindDatasec:
		refs = r.appendEntryWords(refs, vlen, 12, 0)
	case KindLocProto:
		refs = r.appendEntryWords(refs, vlen, 4, 0)
	case KindLocSec:
		for i := range vlen {
			off := recordHdrLen + 12*i
			refs = append(refs, r.word(off), r.word(off+4))
		}
	}
	return refs, kind
}

// appendEntryWords appends to words the word at byte off of each of the
// vlen payload entries of r, each size bytes long. It bounds the payload
// once rather than at every word, as the reference walks call it for every
// member and parameter of a kernel BTF.
func (r record) appendEntryWords(words []uint32, vlen, size, off int) []uint32 {
	entries := record{b: r.b[recordHdrLen : recordHdrLen+vlen*size], swap: r.swap}
	for pos := off; pos+4 <= len(entries.b); pos += size {
		words = append(words, entries.word(pos))
	}
	return words
}
