// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: include/uapi/linux/btf.h
// libbpf-source: src/btf.h
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: enum btf_kind, enum btf_func_linkage, struct btf_type, struct btf_member, struct btf_array, struct btf_enum, struct btf_param, struct btf_var, struct btf_var_secinfo, struct btf_decl_tag, struct btf_enum64, struct btf_loc_param, struct btf_loc, BTF_KIND_MAX, btf_enum_value

package btf

import "fmt"

// Kind is a BTF type kind from enum btf_kind.
type Kind uint8

const (
	KindVoid      Kind = 0
	KindInt       Kind = 1
	KindPtr       Kind = 2
	KindArray     Kind = 3
	KindStruct    Kind = 4
	KindUnion     Kind = 5
	KindEnum      Kind = 6
	KindFwd       Kind = 7
	KindTypedef   Kind = 8
	KindVolatile  Kind = 9
	KindConst     Kind = 10
	KindRestrict  Kind = 11
	KindFunc      Kind = 12
	KindFuncProto Kind = 13
	KindVar       Kind = 14
	KindDatasec   Kind = 15
	KindFloat     Kind = 16
	KindDeclTag   Kind = 17
	KindTypeTag   Kind = 18
	KindEnum64    Kind = 19
	KindLocParam  Kind = 20
	KindLocProto  Kind = 21
	KindLocSec    Kind = 22

	// KindMax is BTF_KIND_MAX, the last kind the parser models. A record
	// of a kind past it is sized from the blob's kind layout section and
	// kept as raw bytes, in Type.Raw.
	KindMax = KindLocSec
)

func (k Kind) String() string {
	switch k {
	case KindVoid:
		return "void"
	case KindInt:
		return "int"
	case KindPtr:
		return "ptr"
	case KindArray:
		return "array"
	case KindStruct:
		return "struct"
	case KindUnion:
		return "union"
	case KindEnum:
		return "enum"
	case KindFwd:
		return "fwd"
	case KindTypedef:
		return "typedef"
	case KindVolatile:
		return "volatile"
	case KindConst:
		return "const"
	case KindRestrict:
		return "restrict"
	case KindFunc:
		return "func"
	case KindFuncProto:
		return "func_proto"
	case KindVar:
		return "var"
	case KindDatasec:
		return "datasec"
	case KindFloat:
		return "float"
	case KindDeclTag:
		return "decl_tag"
	case KindTypeTag:
		return "type_tag"
	case KindEnum64:
		return "enum64"
	case KindLocParam:
		return "loc_param"
	case KindLocProto:
		return "loc_proto"
	case KindLocSec:
		return "locsec"
	default:
		return fmt.Sprintf("kind(%d)", uint8(k))
	}
}

// Int is the BTF_KIND_INT payload. Encoding packs the signedness, bit offset
// and bit width in one word.
type Int struct {
	Encoding uint32
}

// Array is the BTF_KIND_ARRAY payload. Type is the element type, IndexType is
// the index type and Nelems is the number of elements.
type Array struct {
	Type      uint32
	IndexType uint32
	Nelems    uint32
}

// Member is one struct or union member. Offset is in bits; BitfieldSize is
// non-zero for a bitfield.
type Member struct {
	NameOff      uint32
	Name         string
	Type         uint32
	Offset       uint32
	BitfieldSize uint8
}

// Enum is one BTF_KIND_ENUM value. Value is stored signed whatever the
// enum's signedness; EnumValue widens it.
type Enum struct {
	NameOff uint32
	Name    string
	Value   int32
}

// EnumValue returns the 32-bit enumerator e of the enum t as a 64-bit value:
// sign-extended when t's kind flag marks it signed, zero-extended otherwise.
// An unsigned enumerator of 0x80000000 is 0x80000000, not
// 0xffffffff80000000.
func EnumValue(t *Type, e Enum) uint64 {
	if t.KindFlag {
		return uint64(int64(e.Value))
	}
	return uint64(uint32(e.Value))
}

// Enum64 is one BTF_KIND_ENUM64 value.
type Enum64 struct {
	NameOff uint32
	Name    string
	Value   uint64
}

// Param is one function prototype parameter.
type Param struct {
	NameOff uint32
	Name    string
	Type    uint32
}

// Variable linkage values from linux/btf.h.
const (
	VarStatic          uint32 = 0
	VarGlobalAllocated uint32 = 1
	VarGlobalExtern    uint32 = 2
)

// Function linkage values from linux/btf.h. A FUNC keeps its linkage in the
// vlen bits of its info word.
const (
	FuncStatic uint32 = 0
	FuncGlobal uint32 = 1
	FuncExtern uint32 = 2
)

// Var is the BTF_KIND_VAR payload. Linkage is one of the BTF_VAR_* values.
type Var struct {
	Linkage uint32
}

// VarSecInfo is one variable inside a data section. Offset and Size are
// relative to the section.
type VarSecInfo struct {
	Type   uint32
	Offset uint32
	Size   uint32
}

// DeclTag is the BTF_KIND_DECL_TAG payload.
type DeclTag struct {
	ComponentIdx int32
}

// LocParam is the BTF_KIND_LOC_PARAM payload, struct btf_loc_param: the
// BTF_LOC_PARAM_* flags and the vlen 4-byte values they describe, such as a
// register number, an offset or a constant.
type LocParam struct {
	Flags  uint32
	Values []uint32
}

// Loc is one location of a BTF_KIND_LOCSEC, struct btf_loc: the FUNC and
// the LOC_PROTO of the site, both type IDs, and its offset from the start
// of the ELF section the LOCSEC describes.
type Loc struct {
	Func     uint32
	LocProto uint32
	Offset   uint32
}

// Type is one BTF type. SizeOrType is the size for sized kinds and the
// referenced type ID for the other kinds; the kind-specific payload is in the
// corresponding field. Fields that do not apply to the kind are zero.
//
// A LOC_PARAM's SizeOrType is the size of the value it locates, not a type
// ID; its payload is LocParam. A LOC_PROTO's payload is LocProto, the type
// IDs of its LOC_PARAMs, each 0 for a parameter without a location, and a
// LOCSEC's is LocSec. A type of a kind past KindMax, which the parser sizes
// from the kind layout section, keeps the bytes after its 12-byte header in
// Raw, which AppendType writes back as they are; so does a type of kind 0
// that the layout gives a payload. Their type IDs and string offsets are
// unknown, so VisitTypeIDs reports none.
type Type struct {
	ID         uint32
	NameOff    uint32
	Name       string
	Info       uint32
	Kind       Kind
	KindFlag   bool
	Vlen       uint32
	SizeOrType uint32

	Int     *Int
	Array   *Array
	Members []Member
	Enums   []Enum
	Enum64s []Enum64
	Params  []Param
	Var     *Var
	DataSec []VarSecInfo
	DeclTag *DeclTag

	LocParam *LocParam
	LocProto []uint32
	LocSec   []Loc

	Raw []byte

	rawOff uint32
}
