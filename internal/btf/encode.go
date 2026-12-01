// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original BTF type encoder
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-source: src/btf_iter.c
// libbpf-symbols: btf_type_size, btf_field_iter_init, btf_field_iter_next, btf_get_raw_data, btf_type_info

package btf

import "encoding/binary"

// AppendType appends the wire encoding of t to b, the inverse of Parse for
// one type record. The info word is rebuilt from Kind, KindFlag and the
// payload: the vlen of a struct, union, enum, enum64, function prototype,
// data section, LOC_PROTO or LOCSEC is the length of its slice, that of a
// LOC_PARAM the number of its values, and Vlen is used for the other kinds.
// Name offsets are written as stored in the NameOff fields. The payload of
// a type of kind 0 or past KindMax is Raw, written as it is.
func AppendType(b []byte, t *Type, order binary.AppendByteOrder) []byte {
	b = order.AppendUint32(b, t.NameOff)
	b = order.AppendUint32(b, infoWord(t))
	b = order.AppendUint32(b, t.SizeOrType)

	switch t.Kind {
	case KindInt:
		var enc uint32
		if t.Int != nil {
			enc = t.Int.Encoding
		}
		b = order.AppendUint32(b, enc)
	case KindArray:
		var a Array
		if t.Array != nil {
			a = *t.Array
		}
		b = order.AppendUint32(b, a.Type)
		b = order.AppendUint32(b, a.IndexType)
		b = order.AppendUint32(b, a.Nelems)
	case KindStruct, KindUnion:
		b = appendMembers(b, t, order)
	case KindEnum:
		for _, e := range t.Enums {
			b = order.AppendUint32(b, e.NameOff)
			b = order.AppendUint32(b, uint32(e.Value))
		}
	case KindEnum64:
		for _, e := range t.Enum64s {
			b = order.AppendUint32(b, e.NameOff)
			b = order.AppendUint32(b, uint32(e.Value))
			b = order.AppendUint32(b, uint32(e.Value>>32))
		}
	case KindFuncProto:
		for _, p := range t.Params {
			b = order.AppendUint32(b, p.NameOff)
			b = order.AppendUint32(b, p.Type)
		}
	case KindVar:
		var linkage uint32
		if t.Var != nil {
			linkage = t.Var.Linkage
		}
		b = order.AppendUint32(b, linkage)
	case KindDatasec:
		for _, v := range t.DataSec {
			b = order.AppendUint32(b, v.Type)
			b = order.AppendUint32(b, v.Offset)
			b = order.AppendUint32(b, v.Size)
		}
	case KindDeclTag:
		var idx int32
		if t.DeclTag != nil {
			idx = t.DeclTag.ComponentIdx
		}
		b = order.AppendUint32(b, uint32(idx))
	case KindLocParam:
		var p LocParam
		if t.LocParam != nil {
			p = *t.LocParam
		}
		b = order.AppendUint32(b, p.Flags)
		for _, v := range p.Values {
			b = order.AppendUint32(b, v)
		}
	case KindLocProto:
		for _, id := range t.LocProto {
			b = order.AppendUint32(b, id)
		}
	case KindLocSec:
		for _, l := range t.LocSec {
			b = order.AppendUint32(b, l.Func)
			b = order.AppendUint32(b, l.LocProto)
			b = order.AppendUint32(b, l.Offset)
		}
	default:
		if isRawKind(t.Kind) {
			b = append(b, t.Raw...)
		}
	}
	return b
}

// typeLen returns the length of the record AppendType writes for t: the
// header and the payload of its kind, or its Raw bytes.
func typeLen(t *Type) int {
	if isRawKind(t.Kind) {
		return recordHdrLen + len(t.Raw)
	}
	n, _, _ := payloadLen(t.Kind, int(vlenOf(t)))
	return recordHdrLen + n
}

// infoWord returns the info word AppendType writes for t: the kind flag,
// the kind and the vlen, as libbpf's btf_type_info builds it, with the
// kind and the vlen cut to the bits BTF_INFO_KIND and BTF_INFO_VLEN read.
func infoWord(t *Type) uint32 {
	info := (uint32(t.Kind)&infoKindMask)<<24 | vlenOf(t)&infoVlenMask
	if t.KindFlag {
		info |= 1 << 31
	}
	return info
}

// appendMembers encodes struct and union members.
func appendMembers(b []byte, t *Type, order binary.AppendByteOrder) []byte {
	for i := range t.Members {
		m := &t.Members[i]
		b = order.AppendUint32(b, m.NameOff)
		b = order.AppendUint32(b, m.Type)
		b = order.AppendUint32(b, memberOffsetWord(t, m))
	}
	return b
}

// memberOffsetWord returns the offset word of member m of t. With the kind
// flag set, it carries the bitfield size in its top byte.
func memberOffsetWord(t *Type, m *Member) uint32 {
	if t.KindFlag {
		return uint32(m.BitfieldSize)<<24 | m.Offset&0xffffff
	}
	return m.Offset
}

func vlenOf(t *Type) uint32 {
	switch t.Kind {
	case KindStruct, KindUnion:
		return uint32(len(t.Members))
	case KindEnum:
		return uint32(len(t.Enums))
	case KindEnum64:
		return uint32(len(t.Enum64s))
	case KindFuncProto:
		return uint32(len(t.Params))
	case KindDatasec:
		return uint32(len(t.DataSec))
	case KindLocParam:
		if t.LocParam == nil {
			return 0
		}
		return uint32(len(t.LocParam.Values))
	case KindLocProto:
		return uint32(len(t.LocProto))
	case KindLocSec:
		return uint32(len(t.LocSec))
	}
	return t.Vlen
}

// VisitTypeIDs calls fn with a pointer to every type ID field of t, in wire
// order: the type field of forward declarations, pointers, modifiers,
// typedefs, functions, variables and tags, the element and index types of an
// array, member types, the return and parameter types of a function
// prototype, the variables of a data section, the LOC_PARAMs of a
// LOC_PROTO, and the FUNC and then the LOC_PROTO of each location of a
// LOCSEC. A forward declaration's type field is 0 in valid BTF. A
// LOC_PARAM refers to no type, and a type of a kind past KindMax reports
// none, as what its raw payload holds is unknown. fn may rewrite the ID;
// the first error stops the walk.
func (t *Type) VisitTypeIDs(fn func(id *uint32) error) error {
	switch t.Kind {
	case KindFwd, KindPtr, KindTypedef, KindVolatile, KindConst, KindRestrict,
		KindFunc, KindVar, KindTypeTag, KindDeclTag:
		return fn(&t.SizeOrType)
	case KindArray:
		if t.Array == nil {
			return nil
		}
		if err := fn(&t.Array.Type); err != nil {
			return err
		}
		return fn(&t.Array.IndexType)
	case KindStruct, KindUnion:
		for i := range t.Members {
			if err := fn(&t.Members[i].Type); err != nil {
				return err
			}
		}
	case KindFuncProto:
		if err := fn(&t.SizeOrType); err != nil {
			return err
		}
		for i := range t.Params {
			if err := fn(&t.Params[i].Type); err != nil {
				return err
			}
		}
	case KindDatasec:
		for i := range t.DataSec {
			if err := fn(&t.DataSec[i].Type); err != nil {
				return err
			}
		}
	case KindLocProto:
		for i := range t.LocProto {
			if err := fn(&t.LocProto[i]); err != nil {
				return err
			}
		}
	case KindLocSec:
		for i := range t.LocSec {
			if err := fn(&t.LocSec[i].Func); err != nil {
				return err
			}
			if err := fn(&t.LocSec[i].LocProto); err != nil {
				return err
			}
		}
	}
	return nil
}

// Clone returns a deep copy of t, so the copy's payload can be changed
// without touching t.
func (t *Type) Clone() Type {
	c := *t
	c.Members = append([]Member(nil), t.Members...)
	c.Enums = append([]Enum(nil), t.Enums...)
	c.Enum64s = append([]Enum64(nil), t.Enum64s...)
	c.Params = append([]Param(nil), t.Params...)
	c.DataSec = append([]VarSecInfo(nil), t.DataSec...)
	c.LocProto = append([]uint32(nil), t.LocProto...)
	c.LocSec = append([]Loc(nil), t.LocSec...)
	c.Raw = append([]byte(nil), t.Raw...)
	if t.LocParam != nil {
		v := LocParam{Flags: t.LocParam.Flags, Values: append([]uint32(nil), t.LocParam.Values...)}
		c.LocParam = &v
	}
	if t.Int != nil {
		v := *t.Int
		c.Int = &v
	}
	if t.Array != nil {
		v := *t.Array
		c.Array = &v
	}
	if t.Var != nil {
		v := *t.Var
		c.Var = &v
	}
	if t.DeclTag != nil {
		v := *t.DeclTag
		c.DeclTag = &v
	}
	return c
}
