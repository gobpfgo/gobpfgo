// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf_dump.c
// libbpf-source: src/btf.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: btf_dump__dump_type_data, btf_dump_type_data_opts, btf_dump_data, btf_dump_emit_type_cast, btf_dump_data_newline, btf_dump_data_delim, btf_dump_data_pfx, btf_dump_unsupported_data, btf_dump_var_data, btf_dump_string_data, btf_dump_array_data, btf_dump_struct_data, btf_dump_datasec_data, btf_dump_type_data_check_overflow, btf_dump_type_data_check_zero, btf_dump_dump_type_data, btf__resolve_size

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"math"
	"strings"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// BtfDumpTypeDataOpts are the options of BtfDumpDumpTypeData. The zero value
// indents nested values with one tab per level and prints names, types and
// newlines, but no zero-valued members.
type BtfDumpTypeDataOpts struct {
	// IndentStr is printed once per indentation level. Nil means one tab;
	// a non-nil empty string indents nothing. Only the first 31 bytes, up
	// to a NUL byte, are used.
	IndentStr *string
	// IndentLevel is the base indentation level added to the nesting
	// depth. Only its low 8 bits are used, so 257 indents one level.
	IndentLevel int
	// Compact prints the value on one line without indentation.
	Compact bool
	// SkipNames omits member names and type casts.
	SkipNames bool
	// EmitZeroes prints zero-valued members and array elements that are
	// otherwise skipped.
	EmitZeroes bool
	// EmitStrings prints a NUL-terminated char array as a quoted string.
	EmitStrings bool
}

// dumpDataIndentLen is the size of the C library's indent string buffer,
// including its NUL.
const dumpDataIndentLen = 32

// dumpData is the state of one BtfDumpDumpTypeData call.
type dumpData struct {
	data        []byte
	compact     bool
	skipNames   bool
	emitZeroes  bool
	emitStrings bool
	indentLvl   uint8
	indentStr   string

	depth             int
	isArrayMember     bool
	isArrayTerminated bool
	isArrayChar       bool
}

// BtfDumpDumpTypeData prints data as a value of type id, in C initializer
// syntax with a type cast: `(struct point){ .x = (int)1, ... }`. A variable
// prints as its declaration with the value and a data section as each of
// its variables, so the whole contents of a global data map can be printed
// with its DATASEC type. The text goes to the dumper's print function.
//
// It returns the size of the type in bytes. A base type that does not fit
// in data fails with E2BIG and prints nothing; a struct, union or array is
// printed as far as data reaches, a struct stopping with E2BIG at its first
// member that does not fit. Function, prototype, forward and declaration tag
// types fail with EINVAL, or with ENOTSUP after the type cast; an unknown id
// fails with ENOENT; a base type of a size C has no format for fails with
// EINVAL. Text printed before an error is not taken back.
//
// Alignment, which decides how a pointer or an enum is read, is judged by
// the offset into data, so data should start at an 8-byte boundary, as a
// Go allocation of 8 bytes or more does. Members of a nested value that lie
// past the end of data read as zero when deciding whether to skip them.
func BtfDumpDumpTypeData(d *BtfDump, id uint32, data []byte, opts *BtfDumpTypeDataOpts) (int, error) {
	if d == nil || d.freed || d.btf == nil {
		return 0, &Error{Op: "btf_dump__dump_type_data", Errno: unix.EINVAL}
	}
	if _, err := d.btf.TypeByID(id); err != nil {
		return 0, &Error{Op: "btf_dump__dump_type_data", Errno: unix.ENOENT}
	}
	if err := d.resize(); err != nil {
		return 0, &Error{Op: "btf_dump__dump_type_data", Errno: errnoFromError(err), Log: err.Error()}
	}

	d.typed = newDumpData(data, opts)
	ret := d.dumpTypeData("", id, 0, 0, 0)
	d.typed = nil
	if ret < 0 {
		return 0, &Error{Op: "btf_dump__dump_type_data", Errno: unix.Errno(-ret)}
	}
	return ret, nil
}

func newDumpData(data []byte, opts *BtfDumpTypeDataOpts) *dumpData {
	typed := &dumpData{data: data, indentStr: "\t"}
	if opts == nil {
		return typed
	}
	typed.indentLvl = uint8(opts.IndentLevel)
	if opts.IndentStr != nil {
		typed.indentStr = cIndentString(*opts.IndentStr)
	}
	typed.compact = opts.Compact
	typed.skipNames = opts.SkipNames
	typed.emitZeroes = opts.EmitZeroes
	typed.emitStrings = opts.EmitStrings
	return typed
}

// cIndentString returns s as the C library's fixed indent buffer keeps it:
// up to a NUL byte and at most 31 bytes.
func cIndentString(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	if len(s) > dumpDataIndentLen-1 {
		s = s[:dumpDataIndentLen-1]
	}
	return s
}

// negErrno returns errno as the negative int the typed-data helpers return.
func negErrno(errno unix.Errno) int {
	return -int(errno)
}

var errNoData = negErrno(unix.ENODATA)

// dataBytes returns the n bytes of data at off, n at most 16. Bytes past the
// end of data read as zero.
func (t *dumpData) dataBytes(off, n int) [16]byte {
	var b [16]byte
	if off < len(t.data) {
		copy(b[:n], t.data[off:])
	}
	return b
}

func (d *BtfDump) typeByID(id uint32) *btf.Type {
	t, err := d.btf.TypeByID(id)
	if err != nil {
		return nil
	}
	return t
}

// dataNewline is the newline after a value: none when compact and none at
// the top level, so the text does not end with one.
func (d *BtfDump) dataNewline() string {
	if d.typed.compact || d.typed.depth == 0 {
		return ""
	}
	return "\n"
}

// dataDelim is the comma after a nested value.
func (d *BtfDump) dataDelim() string {
	if d.typed.depth == 0 {
		return ""
	}
	return ","
}

// dataPfx prints the indentation of the current depth.
func (d *BtfDump) dataPfx() {
	if d.typed.compact {
		return
	}
	lvl := int(d.typed.indentLvl) + d.typed.depth
	for i := 0; i < lvl; i++ {
		d.print("%s", d.typed.indentStr)
	}
}

// typeValues prints a value followed by its delimiter and newline.
func (d *BtfDump) typeValues(value string) {
	d.print("%s%s%s", value, d.dataDelim(), d.dataNewline())
}

// emitTypeCast prints the type of id as a cast, in parentheses when
// topLevel, without modifiers and anonymous definitions. Array elements and
// variables and data sections, whose values carry their own casts, get none.
func (d *BtfDump) emitTypeCast(id uint32, topLevel bool) {
	if d.typed.isArrayMember {
		return
	}
	t := d.typeByID(id)
	if t == nil || t.Kind == btf.KindVar || t.Kind == btf.KindDatasec {
		return
	}

	if topLevel {
		d.print("(")
	}
	d.skipAnonDefs = true
	d.stripMods = true
	d.emitTypeDecl(id, "", 0)
	d.stripMods = false
	d.skipAnonDefs = false
	if topLevel {
		d.print(")")
	}
}

// btfResolveSize returns the size in bytes of type id, following modifiers,
// typedefs, variables, declaration tags and arrays, with spec's pointer
// size, as PointerSizeOrHost gives it, for a pointer, or a negative errno:
// EINVAL for a type without a size or a chain longer than maxResolveDepth,
// E2BIG when the array sizes overflow 32 bits.
func btfResolveSize(spec *btf.Spec, id uint32) int64 {
	nelems := uint32(1)
	t, err := spec.TypeByID(id)
	for i := 0; i < maxResolveDepth && err == nil && t.Kind != btf.KindVoid; i++ {
		switch t.Kind {
		case btf.KindInt, btf.KindStruct, btf.KindUnion, btf.KindEnum, btf.KindEnum64,
			btf.KindDatasec, btf.KindFloat:
			return scaleResolvedSize(int64(t.SizeOrType), nelems)
		case btf.KindPtr:
			return scaleResolvedSize(int64(spec.PointerSizeOrHost()), nelems)
		case btf.KindTypedef, btf.KindVolatile, btf.KindConst, btf.KindRestrict,
			btf.KindVar, btf.KindDeclTag, btf.KindTypeTag:
			id = t.SizeOrType
		case btf.KindArray:
			if t.Array == nil {
				return int64(negErrno(unix.EINVAL))
			}
			if nelems != 0 && t.Array.Nelems > math.MaxUint32/nelems {
				return int64(negErrno(unix.E2BIG))
			}
			nelems *= t.Array.Nelems
			id = t.Array.Type
		default:
			return int64(negErrno(unix.EINVAL))
		}
		t, err = spec.TypeByID(id)
	}
	return int64(negErrno(unix.EINVAL))
}

func scaleResolvedSize(size int64, nelems uint32) int64 {
	if nelems != 0 && size > math.MaxUint32/int64(nelems) {
		return int64(negErrno(unix.E2BIG))
	}
	return int64(nelems) * size
}

// dumpTypeData prints the value of type id at off, as member fname when it
// is not empty, and returns the size of the type or a negative errno. A
// bitfield member has bitSz bits from bit bitsOffset of the byte at off.
func (d *BtfDump) dumpTypeData(fname string, id uint32, off int, bitsOffset, bitSz uint8) int {
	size := d.checkOverflow(id, off, bitsOffset, bitSz)
	if size < 0 {
		return size
	}
	if err := d.checkZero(id, off, bitsOffset, bitSz); err != 0 {
		// Zero data is skipped, not an error.
		if err == errNoData {
			return size
		}
		return err
	}
	d.dataPfx()

	if !d.typed.skipNames {
		if fname != "" {
			d.print(".%s = ", fname)
		}
		d.emitTypeCast(id, true)
	}

	t, _ := skipModsAndTypedefs(d.btf, id)
	if t == nil {
		return negErrno(unix.EINVAL)
	}
	var err int
	switch t.Kind {
	case btf.KindVoid, btf.KindFwd, btf.KindFunc, btf.KindFuncProto, btf.KindDeclTag,
		btf.KindLocParam, btf.KindLocProto, btf.KindLocSec:
		d.print("<unsupported kind:%d>", uint8(t.Kind))
		err = negErrno(unix.ENOTSUP)
	case btf.KindInt:
		if bitSz != 0 {
			err = d.bitfieldData(t, off, bitsOffset, bitSz)
		} else {
			err = d.intData(t, off)
		}
	case btf.KindFloat:
		err = d.floatData(t, off)
	case btf.KindPtr:
		err = d.ptrData(id, off)
	case btf.KindArray:
		err = d.arrayData(t, off)
	case btf.KindStruct, btf.KindUnion:
		err = d.structData(t, off)
	case btf.KindEnum, btf.KindEnum64:
		err = d.enumMemberData(t, off, bitsOffset, bitSz)
	case btf.KindVar:
		err = d.varData(t, off)
	case btf.KindDatasec:
		err = d.datasecData(t, off)
	default:
		return negErrno(unix.EINVAL)
	}
	if err < 0 {
		return err
	}
	return size
}

// checkOverflow returns the size of type id, or E2BIG when id is a base
// type, or a bitfield, that does not fit in the data at off. A struct,
// union or array is not checked as a whole, so it prints as far as the data
// goes.
func (d *BtfDump) checkOverflow(id uint32, off int, bitsOffset, bitSz uint8) int {
	if bitSz != 0 {
		nrBytes := int(uint8((int(bitsOffset) + int(bitSz) + 7) / 8))
		if off+nrBytes > len(d.typed.data) {
			return negErrno(unix.E2BIG)
		}
		return nrBytes
	}

	size := btfResolveSize(d.btf, id)
	if size < 0 || size >= math.MaxInt32 {
		return negErrno(unix.EINVAL)
	}
	t, _ := skipModsAndTypedefs(d.btf, id)
	if t == nil {
		return negErrno(unix.EINVAL)
	}
	switch t.Kind {
	case btf.KindInt, btf.KindFloat, btf.KindPtr, btf.KindEnum, btf.KindEnum64:
		if off+int(bitsOffset/8)+int(size) > len(d.typed.data) {
			return negErrno(unix.E2BIG)
		}
	}
	return int(size)
}

// checkZero returns ENODATA when the value of type id at off is zero and is
// skipped. Values are never skipped with EmitZeroes, at the top level, or as
// elements of an array that is not a char array, so an array of numbers
// keeps its zeros. A struct, union or array is zero when every member or
// element is; a char array is zero when it starts with NUL.
func (d *BtfDump) checkZero(id uint32, off int, bitsOffset, bitSz uint8) int {
	typed := d.typed
	if typed.emitZeroes || typed.depth == 0 || typed.isArrayMember && !typed.isArrayChar {
		return 0
	}

	t, _ := skipModsAndTypedefs(d.btf, id)
	if t == nil {
		return 0
	}
	switch t.Kind {
	case btf.KindInt:
		if bitSz != 0 {
			return d.bitfieldCheckZero(t, off, bitsOffset, bitSz)
		}
		return d.baseTypeCheckZero(t, off)
	case btf.KindFloat, btf.KindPtr:
		return d.baseTypeCheckZero(t, off)
	case btf.KindArray:
		return d.arrayCheckZero(t, off, bitsOffset)
	case btf.KindStruct, btf.KindUnion:
		for _, m := range t.Members {
			err := d.checkZero(m.Type, off+int(m.Offset/8), uint8(m.Offset%8), m.BitfieldSize)
			if err != errNoData {
				return err
			}
		}
		return errNoData
	case btf.KindEnum, btf.KindEnum64:
		if bitSz != 0 {
			return d.bitfieldCheckZero(t, off, bitsOffset, bitSz)
		}
		value, err := d.getEnumValue(t, off)
		if err != 0 {
			return err
		}
		if value == 0 {
			return errNoData
		}
		return 0
	}
	return 0
}

// arrayCheckZero checks every element of the array t at off; a char array
// whose first byte is NUL is zero.
func (d *BtfDump) arrayCheckZero(t *btf.Type, off int, bitsOffset uint8) int {
	if t.Array == nil {
		return 0
	}
	elemTypeID := t.Array.Type
	elemSize := uint32(btfResolveSize(d.btf, elemTypeID))
	elemType, _ := skipModsAndTypedefs(d.btf, elemTypeID)
	isChar := elemType != nil && elemType.Kind == btf.KindInt && elemSize == 1

	for i := uint32(0); i < t.Array.Nelems; i++ {
		if i == 0 && isChar && d.typed.dataBytes(off, 1)[0] == 0 {
			return errNoData
		}
		err := d.checkZero(elemTypeID, off+int(i*elemSize), bitsOffset, 0)
		if err != errNoData {
			return err
		}
	}
	return errNoData
}

// varData prints a variable as `[static |extern ]type name = (type)value`.
func (d *BtfDump) varData(v *btf.Type, off int) int {
	linkage := ""
	if v.Var != nil {
		switch v.Var.Linkage {
		case btf.VarStatic:
			linkage = "static "
		case btf.VarGlobalExtern:
			linkage = "extern "
		}
	}

	d.print("%s", linkage)
	typeID := v.SizeOrType
	d.emitTypeCast(typeID, false)
	d.print(" %s = ", v.Name)
	return d.dumpTypeData("", typeID, off, 0, 0)
}

// stringData prints the char array t at off as a quoted string when a NUL
// ends it within the array, escaping unprintable bytes. It returns EINVAL
// when the array has no NUL and E2BIG when the data ends first; the caller
// then prints the array element by element.
func (d *BtfDump) stringData(t *btf.Type, off int) int {
	data := d.typed.data
	nelems := int(t.Array.Nelems)
	i := 0
	for ; i < nelems; i++ {
		if off+i >= len(data) {
			return negErrno(unix.E2BIG)
		}
		if data[off+i] == 0 {
			break
		}
	}
	if i == nelems {
		return negErrno(unix.EINVAL)
	}

	d.dataPfx()
	d.print("\"")
	for i := 0; i < nelems; i++ {
		c := data[off+i]
		if c == 0 {
			break
		}
		if isPrint(c) {
			d.print("%c", c)
		} else {
			d.print("\\x%02x", c)
		}
	}
	d.print("\"")
	return 0
}

// arrayData prints the array t at off element by element, or as a string
// with EmitStrings. An array of one-byte integers is a char array: from
// then on, until the call returns, one-byte integers print as characters
// and zero elements of later arrays are skipped. Elements that do not fit
// in the data are left out.
func (d *BtfDump) arrayData(t *btf.Type, off int) int {
	if t.Array == nil {
		return negErrno(unix.EINVAL)
	}
	typed := d.typed
	elemTypeID := t.Array.Type
	elemType, _ := skipModsAndTypedefs(d.btf, elemTypeID)
	elemSize := btfResolveSize(d.btf, elemTypeID)
	if elemSize <= 0 {
		return negErrno(unix.EINVAL)
	}

	if elemType != nil && elemType.Kind == btf.KindInt && elemSize == 1 {
		if typed.emitStrings && d.stringData(t, off) == 0 {
			return 0
		}
		typed.isArrayChar = true
	}

	// The depth goes up before the bracket, so that dataNewline sees a
	// nested value, and down before the closing one.
	typed.depth++
	d.print("[%s", d.dataNewline())

	isArrayMember := typed.isArrayMember
	typed.isArrayMember = true
	isArrayTerminated := typed.isArrayTerminated
	typed.isArrayTerminated = false
	for i := uint32(0); i < t.Array.Nelems; i++ {
		if typed.isArrayTerminated {
			break
		}
		d.dumpTypeData("", elemTypeID, off+int(int64(i)*elemSize), 0, 0)
	}
	typed.isArrayMember = isArrayMember
	typed.isArrayTerminated = isArrayTerminated
	typed.depth--
	d.dataPfx()
	d.typeValues("]")
	return 0
}

// structData prints the struct or union t at off member by member. A
// member that fails stops it with the member's error, without the closing
// brace and with the depth left raised, as in the C library.
func (d *BtfDump) structData(t *btf.Type, off int) int {
	typed := d.typed
	typed.depth++
	d.print("{%s", d.dataNewline())

	err := 0
	for _, m := range t.Members {
		err = d.dumpTypeData(m.Name, m.Type, off+int(m.Offset/8), uint8(m.Offset%8), m.BitfieldSize)
		if err < 0 {
			return err
		}
	}
	typed.depth--
	d.dataPfx()
	d.typeValues("}")
	return err
}

// datasecData prints `SEC("name") ` and each variable of the data section t
// followed by a semicolon.
func (d *BtfDump) datasecData(t *btf.Type, off int) int {
	d.typeValues("SEC(\"" + t.Name + "\") ")
	for _, vsi := range t.DataSec {
		if err := d.dumpTypeData("", vsi.Type, off+int(vsi.Offset), 0, 0); err < 0 {
			return err
		}
		d.print(";")
	}
	return 0
}
