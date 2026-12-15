// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf_dump.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: btf_dump_get_bitfield_value, btf_dump_bitfield_check_zero, btf_dump_bitfield_data, btf_dump_base_type_check_zero, ptr_is_aligned, btf_dump_int_data, btf_dump_float_data, btf_dump_ptr_data, btf_dump_get_enum_value, btf_dump_enum_data

//go:build linux && (amd64 || arm64)

package libbpf

// The value formatters read data in the host's byte order. The port builds
// only for little-endian machines, so they follow the C library's
// little-endian branches.

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"runtime"
	"strconv"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// isPrint reports whether c is printable in the C locale.
func isPrint(c byte) bool {
	return c >= 0x20 && c <= 0x7e
}

// getBitfieldValue returns the bitSz bits from bit bitsOffset of the
// integer or enum t at off. It reads the bytes that hold the bitfield, which
// can be more than t's size in a packed struct, and shifts the bits into
// place; a shift by 64 or more gives 0, as in the C library built with GCC,
// where such a shift is undefined. A type wider than 8 bytes, or a bitfield
// spread over more than 8 bytes, is EINVAL.
func (d *BtfDump) getBitfieldValue(t *btf.Type, off int, bitsOffset, bitSz uint8) (uint64, int) {
	startBit := bitsOffset % 8
	nrBytes := int(uint8((int(startBit) + int(bitSz) + 7) / 8))
	if off+nrBytes > len(d.typed.data) {
		return 0, negErrno(unix.E2BIG)
	}
	if t.SizeOrType > 8 || nrBytes > 8 {
		return 0, negErrno(unix.EINVAL)
	}

	b := d.typed.dataBytes(off, nrBytes)
	var num uint64
	for i := nrBytes - 1; i >= 0; i-- {
		num = num*256 + uint64(b[i])
	}
	nrCopyBits := uint8(bitSz + bitsOffset)
	leftShiftBits := uint16(64 - uint16(nrCopyBits))
	rightShiftBits := uint16(64 - uint16(bitSz))
	return (num << leftShiftBits) >> rightShiftBits, 0
}

func (d *BtfDump) bitfieldCheckZero(t *btf.Type, off int, bitsOffset, bitSz uint8) int {
	value, err := d.getBitfieldValue(t, off, bitsOffset, bitSz)
	if err != 0 {
		return err
	}
	if value == 0 {
		return errNoData
	}
	return 0
}

// bitfieldData prints an integer bitfield in hex, without its sign.
func (d *BtfDump) bitfieldData(t *btf.Type, off int, bitsOffset, bitSz uint8) int {
	value, err := d.getBitfieldValue(t, off, bitsOffset, bitSz)
	if err != 0 {
		return err
	}
	d.typeValues(fmt.Sprintf("0x%x", value))
	return 0
}

// baseTypeCheckZero returns ENODATA when the integer, float or pointer t at
// off is all zero bytes.
func (d *BtfDump) baseTypeCheckZero(t *btf.Type, off int) int {
	nrBytes := int(t.SizeOrType)
	if t.Kind == btf.KindPtr {
		nrBytes = d.ptrSz
	}
	if nrBytes < 1 || nrBytes > 16 {
		return negErrno(unix.EINVAL)
	}

	b := d.typed.dataBytes(off, nrBytes)
	for _, c := range b[:nrBytes] {
		if c != 0 {
			return 0
		}
	}
	return errNoData
}

// ptrIsAligned reports whether off is a multiple of the alignment of type
// id. A type without an alignment is not aligned.
func (d *BtfDump) ptrIsAligned(id uint32, off int) bool {
	align, err := d.btf.AlignOf(id)
	if err != nil || align == 0 {
		return false
	}
	return off%align == 0
}

// intData prints an integer in decimal, a 16-byte one in hex, and a
// one-byte one in a char array as a quoted character when printable. A NUL
// in a char array prints '\0' and ends the array; a one-byte integer after
// the end prints no value at all.
func (d *BtfDump) intData(t *btf.Type, off int) int {
	sz := int(t.SizeOrType)
	if sz == 0 || sz > 16 {
		return negErrno(unix.EINVAL)
	}
	sign := btfIntEncoding(t)&btfIntSigned != 0
	b := d.typed.dataBytes(off, sz)

	switch sz {
	case 16:
		lsi := binary.LittleEndian.Uint64(b[0:8])
		msi := binary.LittleEndian.Uint64(b[8:16])
		if msi == 0 {
			d.typeValues(fmt.Sprintf("0x%x", lsi))
		} else {
			d.typeValues(fmt.Sprintf("0x%x%016x", msi, lsi))
		}
	case 8:
		v := binary.LittleEndian.Uint64(b[:8])
		d.typeValues(formatCInt(int64(v), v, sign))
	case 4:
		v := binary.LittleEndian.Uint32(b[:4])
		d.typeValues(formatCInt(int64(int32(v)), uint64(v), sign))
	case 2:
		v := binary.LittleEndian.Uint16(b[:2])
		d.typeValues(formatCInt(int64(int16(v)), uint64(v), sign))
	case 1:
		d.charData(b[0], sign)
	default:
		return negErrno(unix.EINVAL)
	}
	return 0
}

func (d *BtfDump) charData(c byte, sign bool) {
	typed := d.typed
	if typed.isArrayChar {
		if typed.isArrayTerminated {
			return
		}
		if c == 0 {
			d.typeValues("'\\0'")
			typed.isArrayTerminated = true
			return
		}
		if isPrint(c) {
			d.typeValues(fmt.Sprintf("'%c'", c))
			return
		}
	}
	d.typeValues(formatCInt(int64(int8(c)), uint64(c), sign))
}

func formatCInt(signed int64, unsigned uint64, sign bool) string {
	if sign {
		return strconv.FormatInt(signed, 10)
	}
	return strconv.FormatUint(unsigned, 10)
}

// floatData prints a float, double or 16-byte long double as C's %f does.
// Other sizes fail with EINVAL.
func (d *BtfDump) floatData(t *btf.Type, off int) int {
	b := d.typed.dataBytes(off, 16)
	switch t.SizeOrType {
	case 16:
		d.typeValues(formatLongDouble(b))
	case 8:
		d.typeValues(formatCDouble(math.Float64frombits(binary.LittleEndian.Uint64(b[:8]))))
	case 4:
		d.typeValues(formatCDouble(float64(math.Float32frombits(binary.LittleEndian.Uint32(b[:4])))))
	default:
		return negErrno(unix.EINVAL)
	}
	return 0
}

// formatCDouble formats v as glibc's %f does: six decimals, correctly
// rounded, and inf, -inf, nan or -nan.
func formatCDouble(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "inf"
	case math.IsInf(v, -1):
		return "-inf"
	case math.IsNaN(v):
		if math.Signbit(v) {
			return "-nan"
		}
		return "nan"
	}
	return strconv.FormatFloat(v, 'f', 6, 64)
}

// formatLongDouble formats a 16-byte long double as glibc's %Lf does. The
// format is the machine's: the x87 80-bit extended format on amd64 and IEEE
// binary128 on arm64.
func formatLongDouble(b [16]byte) string {
	lo := binary.LittleEndian.Uint64(b[0:8])
	hi := binary.LittleEndian.Uint64(b[8:16])
	if runtime.GOARCH == "amd64" {
		return formatX87(lo, uint16(hi))
	}
	return formatBinary128(lo, hi)
}

// formatX87 formats the x87 extended value with the 64-bit mantissa mant,
// whose top bit is the explicit integer bit, and the sign and 15-bit
// exponent in se.
func formatX87(mant uint64, se uint16) string {
	neg := se&0x8000 != 0
	exp := int(se & 0x7fff)
	if exp == 0x7fff {
		return formatSpecial(neg, mant<<1 == 0)
	}
	if exp == 0 {
		exp = 1
	}
	m := new(big.Float).SetPrec(64).SetUint64(mant)
	return formatBigFloat(neg, m.SetMantExp(m, exp-16383-63))
}

// formatBinary128 formats the IEEE binary128 value whose low and high
// halves are lo and hi.
func formatBinary128(lo, hi uint64) string {
	neg := hi>>63 != 0
	exp := int(hi >> 48 & 0x7fff)
	frac := new(big.Int).Lsh(new(big.Int).SetUint64(hi&(1<<48-1)), 64)
	frac.Or(frac, new(big.Int).SetUint64(lo))
	if exp == 0x7fff {
		return formatSpecial(neg, frac.Sign() == 0)
	}
	if exp == 0 {
		exp = 1
	} else {
		frac.SetBit(frac, 112, 1)
	}
	m := new(big.Float).SetPrec(113).SetInt(frac)
	return formatBigFloat(neg, m.SetMantExp(m, exp-16383-112))
}

func formatSpecial(neg, inf bool) string {
	text := "nan"
	if inf {
		text = "inf"
	}
	if neg {
		return "-" + text
	}
	return text
}

// formatBigFloat formats the exact magnitude m with six decimals, rounded
// half to even as glibc rounds an exact tie.
func formatBigFloat(neg bool, m *big.Float) string {
	text := m.Text('f', 6)
	if neg {
		return "-" + text
	}
	return text
}

// ptrData prints a pointer as glibc's %p does, (nil) for NULL, when it is
// aligned and of the host's size, and otherwise in hex, of 4 or 8 bytes as
// the BTF's pointer size says.
func (d *BtfDump) ptrData(id uint32, off int) int {
	b := d.typed.dataBytes(off, d.ptrSz)
	if d.ptrIsAligned(id, off) && d.ptrSz == btf.HostPointerSize {
		if v := binary.LittleEndian.Uint64(b[:8]); v != 0 {
			d.typeValues(fmt.Sprintf("0x%x", v))
		} else {
			d.typeValues("(nil)")
		}
		return 0
	}
	if d.ptrSz == 4 {
		d.typeValues(fmt.Sprintf("0x%x", binary.LittleEndian.Uint32(b[:4])))
	} else {
		d.typeValues(fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(b[:8])))
	}
	return 0
}

// getEnumValue returns the value of the enum t at off, sign-extended when t
// is signed. The C library copies an unaligned enum into an aligned buffer
// before the same loads; a byte slice needs no alignment, so aligned and
// unaligned data read alike. A size other than 1, 2, 4 or 8 is EINVAL.
func (d *BtfDump) getEnumValue(t *btf.Type, off int) (int64, int) {
	return enumValueFromBytes(t, d.typed.dataBytes(off, 8))
}

// enumValueFromBytes returns the enum t stored in the little-endian bytes
// b, sign-extended when t is signed.
func enumValueFromBytes(t *btf.Type, b [16]byte) (int64, int) {
	signed := t.KindFlag
	switch t.SizeOrType {
	case 8:
		return int64(binary.LittleEndian.Uint64(b[:8])), 0
	case 4:
		v := binary.LittleEndian.Uint32(b[:4])
		if signed {
			return int64(int32(v)), 0
		}
		return int64(v), 0
	case 2:
		v := binary.LittleEndian.Uint16(b[:2])
		if signed {
			return int64(int16(v)), 0
		}
		return int64(v), 0
	case 1:
		if signed {
			return int64(int8(b[0])), 0
		}
		return int64(b[0]), 0
	}
	return 0, negErrno(unix.EINVAL)
}

// enumMemberData prints the enum t of type id at off, or a bitfield of it.
// A bitfield's bits are read as an integer and then as an enum of t's size
// in memory, so a signed bitfield is not sign-extended from its own top bit.
func (d *BtfDump) enumMemberData(t *btf.Type, off int, bitsOffset, bitSz uint8) int {
	if bitSz == 0 {
		value, err := d.getEnumValue(t, off)
		if err != 0 {
			return err
		}
		return d.enumData(t, value)
	}

	bits, err := d.getBitfieldValue(t, off, bitsOffset, bitSz)
	if err != 0 {
		return err
	}
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:8], bits)
	value, err := enumValueFromBytes(t, b)
	if err != 0 {
		return err
	}
	return d.enumData(t, value)
}

// enumData prints the name of the first enumerator of t equal to value, or
// the number. A 32-bit enumerator is compared extended by t's signedness,
// so an unsigned enum's value with bit 31 set finds its name. The C
// library's format for a signed enum's number has no delimiter or newline,
// because the delimiter format joins only the unsigned branch of its
// conditional; that is kept.
func (d *BtfDump) enumData(t *btf.Type, value int64) int {
	signed := t.KindFlag
	if t.Kind == btf.KindEnum {
		for _, e := range t.Enums {
			if uint64(value) == btf.EnumValue(t, e) {
				d.typeValues(e.Name)
				return 0
			}
		}
		if signed {
			d.print("%d", int32(value))
		} else {
			d.typeValues(strconv.FormatUint(uint64(uint32(value)), 10))
		}
		return 0
	}

	for _, e := range t.Enum64s {
		if uint64(value) == e.Value {
			d.typeValues(e.Name)
			return 0
		}
	}
	if signed {
		d.print("%dLL", value)
	} else {
		d.typeValues(strconv.FormatUint(uint64(value), 10) + "ULL")
	}
	return 0
}
