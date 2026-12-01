// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-source: src/libbpf_internal.h
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf_ext_header, btf_ext_info_sec, bpf_func_info, bpf_line_info, bpf_core_relo, btf_ext_visit_type_ids, btf_ext_visit_str_offs, btf_ext_parse, btf_ext_parse_info, btf_ext_parse_sec_info

package btf

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// extMagic is the .BTF.ext magic from the UAPI.
const extMagic = 0xeb9f

// extHeaderSize is sizeof(struct btf_ext_header). extHeaderMinLen is the end
// of its line_info_len field: the shortest header, which has no CO-RE
// relocation fields. extHdrLenEnd is the end of its hdr_len field.
const (
	extHeaderSize   = 32
	extHeaderMinLen = 24
	extHdrLenEnd    = 8
)

// ExtSpec holds the function, line and CO-RE relocation records of a
// .BTF.ext section.
type ExtSpec struct {
	FuncInfos []FuncInfoSection
	LineInfos []LineInfoSection
	CoreRelos []CoreReloSection
}

// FuncInfoSection groups the function records of one program section.
type FuncInfoSection struct {
	Section string
	Records []FuncInfo
}

// FuncInfo is one struct bpf_func_info record.
type FuncInfo struct {
	InsnOff uint32
	TypeID  uint32
}

// LineInfoSection groups the line records of one program section.
type LineInfoSection struct {
	Section string
	Records []LineInfo
}

// LineInfo is one struct bpf_line_info record. InsnOff is the byte offset of
// the instruction from the start of the section, as Clang emits it;
// FileNameOff and LineOff are string offsets into the object BTF.
type LineInfo struct {
	InsnOff     uint32
	FileNameOff uint32
	LineOff     uint32
	LineCol     uint32
}

// CoreReloSection groups the CO-RE records of one program section.
type CoreReloSection struct {
	Section string
	Relos   []CoreRelo
}

// CoreRelo is one struct bpf_core_relo record.
type CoreRelo struct {
	InsnOff      uint32
	TypeID       uint32
	AccessStrOff uint32
	Kind         CoreReloKind
}

// extRecordSection is one decoded section block of a .BTF.ext subsection.
type extRecordSection struct {
	name    string
	recSize int
	records []byte
}

// ParseExt parses the .BTF.ext data against the matching BTF spec and decodes
// the function, line and CO-RE subsections.
//
// The header offsets are relative to hdr_len, as the UAPI defines. The data
// is read in the byte order of its magic, the host's or the other one, as
// btf_ext_parse reads it, whatever the order of the object that holds it; a
// subsection in the other order must have records of exactly the minimum
// size. The section names and access strings are resolved through spec, so
// spec must be the .BTF blob from the same object. A section whose name is
// empty, or whose name offset is past the string table, is kept with an
// empty Section, which no program section has: libbpf's
// bpf_object__init_btf maps neither to an ELF section.
func ParseExt(data []byte, spec *Spec) (*ExtSpec, error) {
	hdr, err := extHeaderOf(data, spec)
	if err != nil {
		return nil, err
	}

	funcSections, err := parseExtRecords(data, spec, hdr, extFuncInfoField, FuncInfoMinSize, "func")
	if err != nil {
		return nil, err
	}
	lineSections, err := parseExtRecords(data, spec, hdr, extLineInfoField, LineInfoMinSize, "line")
	if err != nil {
		return nil, err
	}
	coreSections, err := parseExtRecords(data, spec, hdr, extCoreReloField, CoreReloMinSize, "core")
	if err != nil {
		return nil, err
	}

	var ext ExtSpec
	for _, section := range funcSections {
		ext.FuncInfos = append(ext.FuncInfos, FuncInfoSection{Section: section.name, Records: decodeFuncInfos(hdr.order, section)})
	}
	for _, section := range lineSections {
		ext.LineInfos = append(ext.LineInfos, LineInfoSection{Section: section.name, Records: decodeLineInfos(hdr.order, section)})
	}
	for _, section := range coreSections {
		ext.CoreRelos = append(ext.CoreRelos, CoreReloSection{Section: section.name, Relos: decodeCoreRelos(hdr.order, section)})
	}

	return &ext, nil
}

// Minimum record sizes of the .BTF.ext subsections: struct bpf_func_info,
// struct bpf_line_info and struct bpf_core_relo. A record may be larger.
const (
	FuncInfoMinSize = 8
	LineInfoMinSize = 16
	CoreReloMinSize = 16
)

// Offsets of the offset and length pairs of each subsection in the .BTF.ext
// header.
const (
	extFuncInfoField = 8
	extLineInfoField = 16
	extCoreReloField = 24
)

// ExtRecords is one section block of a .BTF.ext subsection: the program
// section it describes, the record size and the raw records.
type ExtRecords struct {
	Section string
	RecSize int
	Records []byte
}

// ExtRaw holds the function, line and CO-RE records of a .BTF.ext section
// without decoding them, one block per program section in file order.
type ExtRaw struct {
	FuncInfo []ExtRecords
	LineInfo []ExtRecords
	CoreRelo []ExtRecords
}

// ParseExtRaw validates the .BTF.ext header and splits the function, line and
// CO-RE subsections into raw record blocks, as ParseExt reads them. Section
// names are resolved through spec, which must be the .BTF blob from the same
// object, and an empty or unresolvable one is empty, as in ParseExt; the
// records themselves are not checked. The records are in the host's byte
// order: those of a .BTF.ext in the other order are copied with every
// 32-bit word swapped, as btf_ext_parse swaps them in place.
func ParseExtRaw(data []byte, spec *Spec) (*ExtRaw, error) {
	hdr, err := extHeaderOf(data, spec)
	if err != nil {
		return nil, err
	}

	var raw ExtRaw
	subsections := []struct {
		field, minRec int
		what          string
		out           *[]ExtRecords
	}{
		{extFuncInfoField, FuncInfoMinSize, "func", &raw.FuncInfo},
		{extLineInfoField, LineInfoMinSize, "line", &raw.LineInfo},
		{extCoreReloField, CoreReloMinSize, "core", &raw.CoreRelo},
	}
	for _, sub := range subsections {
		sections, err := parseExtRecords(data, spec, hdr, sub.field, sub.minRec, sub.what)
		if err != nil {
			return nil, err
		}
		for _, s := range sections {
			*sub.out = append(*sub.out, ExtRecords{Section: s.name, RecSize: s.recSize, Records: hostOrderWords(s.records, hdr.swapped)})
		}
	}
	return &raw, nil
}

// hostOrderWords returns records in the host's byte order: records itself,
// or, when swapped is set, a copy with every 32-bit word byte-swapped. A
// subsection in the other byte order has records of the minimum size,
// which are 32-bit words only.
func hostOrderWords(records []byte, swapped bool) []byte {
	if !swapped {
		return records
	}
	out := make([]byte, len(records))
	for i := 0; i+4 <= len(records); i += 4 {
		binary.NativeEndian.PutUint32(out[i:], otherEndian.Uint32(records[i:]))
	}
	return out
}

// extHdr is what extHeader reads from a .BTF.ext header: its length, the
// byte order of the data, from its magic, and whether that order is not the
// host's.
type extHdr struct {
	len     int
	order   binary.ByteOrder
	swapped bool
}

// otherEndian is the byte order that is not the host's.
var otherEndian = func() binary.ByteOrder {
	if hostSwap {
		return binary.LittleEndian
	}
	return binary.BigEndian
}()

// extHeaderOf validates the .BTF.ext header of data for a parse against
// spec, as extHeader describes.
func extHeaderOf(data []byte, spec *Spec) (extHdr, error) {
	if spec == nil {
		return extHdr{}, fmt.Errorf("btf: nil spec")
	}
	return extHeader(data)
}

// extHeader validates the .BTF.ext header without a spec and returns it,
// with btf_ext_parse's checks in its order: data too short for the header
// length or with a magic in neither byte order is EINVAL; a version other
// than 1 or nonzero flags is ENOTSUP; and a header past the data or
// reaching its end, or too short for the function and line info fields,
// is EINVAL. The magic sets the byte order of the rest. A header shorter
// than the CO-RE relocation fields has none.
func extHeader(data []byte) (extHdr, error) {
	if len(data) < extHdrLenEnd {
		return extHdr{}, fmt.Errorf("btf: .BTF.ext header too short: %w", syscall.EINVAL)
	}
	hdr := extHdr{order: binary.NativeEndian}
	switch {
	case binary.NativeEndian.Uint16(data) == extMagic:
	case otherEndian.Uint16(data) == extMagic:
		hdr.order, hdr.swapped = otherEndian, true
	default:
		return extHdr{}, fmt.Errorf("btf: .BTF.ext bad magic %#x: %w", binary.NativeEndian.Uint16(data), syscall.EINVAL)
	}
	if data[2] != 1 {
		return extHdr{}, fmt.Errorf("btf: .BTF.ext unsupported version %d: %w", data[2], syscall.ENOTSUP)
	}
	if data[3] != 0 {
		return extHdr{}, fmt.Errorf("btf: .BTF.ext unsupported flags %#x: %w", data[3], syscall.ENOTSUP)
	}

	hdrLen := uint64(hdr.order.Uint32(data[4:]))
	switch {
	case hdrLen > uint64(len(data)):
		return extHdr{}, fmt.Errorf("btf: .BTF.ext header length %d past the data: %w", hdrLen, syscall.EINVAL)
	case hdrLen == uint64(len(data)):
		return extHdr{}, fmt.Errorf("btf: .BTF.ext has no data: %w", syscall.EINVAL)
	case hdrLen < extHeaderMinLen:
		return extHdr{}, fmt.Errorf("btf: .BTF.ext header length %d misses func_info and line_info: %w", hdrLen, syscall.EINVAL)
	}
	hdr.len = int(hdrLen)
	return hdr, nil
}

// parseExtRecords decodes one .BTF.ext subsection at the given header field
// offset and resolves each section name through spec. A name offset past
// the string table gives an empty name, which libbpf's btf__name_by_offset
// reports as NULL and bpf_object__init_btf skips like an empty name.
func parseExtRecords(data []byte, spec *Spec, hdr extHdr, fieldOff, minRec int, what string) ([]extRecordSection, error) {
	secs, err := extInfoSecs(data, hdr, fieldOff, minRec, what)
	if err != nil {
		return nil, err
	}

	sections := make([]extRecordSection, 0, len(secs))
	for _, sec := range secs {
		name, err := spec.String(hdr.order.Uint32(data[sec.nameOff:]))
		if err != nil {
			name = ""
		}
		records := data[sec.recOff : sec.recOff+sec.count*sec.recSize]
		sections = append(sections, extRecordSection{name: name, recSize: sec.recSize, records: records})
	}
	return sections, nil
}

// extInfoSec locates one section block of a .BTF.ext subsection in the
// section data: the position of its name offset and of its first record, the
// record size and the record count.
type extInfoSec struct {
	nameOff int
	recOff  int
	recSize int
	count   int
}

// extInfoSecs walks one .BTF.ext subsection at the given header field
// offset. A subsection starts with its record size, followed by section
// blocks of a name offset, a record count and the records. A subsection
// whose fields the header is too short for is absent, and one with a
// record size and no section block is EINVAL, as btf_ext_parse_sec_info
// refuses it. The record size must be at least minRec and a multiple of 4,
// and exactly minRec in data of the other byte order than the host's,
// whose records libbpf can only byte-swap at their known size.
func extInfoSecs(data []byte, hdr extHdr, fieldOff, minRec int, what string) ([]extInfoSec, error) {
	hdrLen, order := hdr.len, hdr.order
	if fieldOff+8 > hdrLen {
		return nil, nil
	}
	off := int(order.Uint32(data[fieldOff:]))
	length := int(order.Uint32(data[fieldOff+4:]))
	if length == 0 {
		return nil, nil
	}
	if off > len(data)-hdrLen || length > len(data)-hdrLen-off {
		return nil, fmt.Errorf("btf: .BTF.ext %s section out of bounds", what)
	}
	if off%4 != 0 {
		return nil, fmt.Errorf("btf: .BTF.ext %s section is not 4-byte aligned", what)
	}

	pos, end := hdrLen+off, hdrLen+off+length
	if end-pos < 4 {
		return nil, fmt.Errorf("btf: .BTF.ext %s section has no record size", what)
	}
	recSize := int(order.Uint32(data[pos:]))
	if recSize < minRec || (hdr.swapped && recSize != minRec) || recSize%4 != 0 {
		return nil, fmt.Errorf("btf: .BTF.ext %s record size %d is invalid: %w", what, recSize, syscall.EINVAL)
	}
	pos += 4
	if pos == end {
		return nil, fmt.Errorf("btf: .BTF.ext %s section has no records: %w", what, syscall.EINVAL)
	}

	var secs []extInfoSec
	for pos < end {
		if end-pos < 8 {
			return nil, fmt.Errorf("btf: .BTF.ext %s section header is truncated", what)
		}
		numInfo := int(order.Uint32(data[pos+4:]))
		if numInfo <= 0 {
			return nil, fmt.Errorf("btf: .BTF.ext %s section has no records", what)
		}
		recordsLen := numInfo * recSize
		if recordsLen/recSize != numInfo || recordsLen > end-pos-8 {
			return nil, fmt.Errorf("btf: .BTF.ext %s records are truncated", what)
		}

		secs = append(secs, extInfoSec{nameOff: pos, recOff: pos + 8, recSize: recSize, count: numInfo})
		pos += 8 + recordsLen
	}
	return secs, nil
}

// Field offsets inside the .BTF.ext records: the type ID of a function or
// CO-RE record, the file name and line string offsets of a line record, and
// the access string offset of a CO-RE record.
const (
	extRecTypeID    = 4
	extRecFileName  = 4
	extRecLine      = 8
	extRecAccessStr = 8
)

// visitExtTypeIDs calls fn with the type ID of every function record, then
// of every CO-RE record, of the .BTF.ext section data, and stores the value
// fn leaves back into data, in the data's own byte order. The first error
// stops the walk.
func visitExtTypeIDs(data []byte, fn func(id *uint32) error) error {
	recFields := map[int][]int{
		extFuncInfoField: {extRecTypeID},
		extCoreReloField: {extRecTypeID},
	}
	return visitExt(data, false, recFields, fn)
}

// visitExtStrOffs calls fn with every string offset of the .BTF.ext section
// data, and stores the value fn leaves back into data: the name of each
// function section; the name of each line section and the file name and
// line of each of its records; and the name of each CO-RE section and the
// access string of each of its records. The values are read and stored in
// the data's own byte order. The first error stops the walk.
func visitExtStrOffs(data []byte, fn func(off *uint32) error) error {
	recFields := map[int][]int{
		extLineInfoField: {extRecFileName, extRecLine},
		extCoreReloField: {extRecAccessStr},
	}
	return visitExt(data, true, recFields, fn)
}

// visitExt walks the function, line and CO-RE subsections of the .BTF.ext
// section data in that order. For each section block it visits the name
// offset when names is set, then the record fields that recFields lists for
// the subsection, record by record, in the byte order of the data's magic.
func visitExt(data []byte, names bool, recFields map[int][]int, fn func(v *uint32) error) error {
	hdr, err := extHeader(data)
	if err != nil {
		return err
	}

	subsections := []struct {
		field, minRec int
		what          string
	}{
		{extFuncInfoField, FuncInfoMinSize, "func"},
		{extLineInfoField, LineInfoMinSize, "line"},
		{extCoreReloField, CoreReloMinSize, "core"},
	}
	for _, sub := range subsections {
		secs, err := extInfoSecs(data, hdr, sub.field, sub.minRec, sub.what)
		if err != nil {
			return err
		}
		for _, sec := range secs {
			if names {
				if err := visitWord(data, sec.nameOff, hdr.order, fn); err != nil {
					return err
				}
			}
			for i := 0; i < sec.count; i++ {
				rec := sec.recOff + i*sec.recSize
				for _, f := range recFields[sub.field] {
					if err := visitWord(data, rec+f, hdr.order, fn); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// visitWord calls fn with the 32-bit word at data[off] and stores the value
// fn leaves back.
func visitWord(data []byte, off int, order binary.ByteOrder, fn func(v *uint32) error) error {
	v := order.Uint32(data[off:])
	if err := fn(&v); err != nil {
		return err
	}
	order.PutUint32(data[off:], v)
	return nil
}

func decodeFuncInfos(order binary.ByteOrder, section extRecordSection) []FuncInfo {
	records := make([]FuncInfo, 0, len(section.records)/section.recSize)
	for i := 0; i < len(section.records); i += section.recSize {
		rec := section.records[i:]
		records = append(records, FuncInfo{
			InsnOff: order.Uint32(rec),
			TypeID:  order.Uint32(rec[4:]),
		})
	}
	return records
}

func decodeLineInfos(order binary.ByteOrder, section extRecordSection) []LineInfo {
	records := make([]LineInfo, 0, len(section.records)/section.recSize)
	for i := 0; i < len(section.records); i += section.recSize {
		rec := section.records[i:]
		records = append(records, LineInfo{
			InsnOff:     order.Uint32(rec),
			FileNameOff: order.Uint32(rec[4:]),
			LineOff:     order.Uint32(rec[8:]),
			LineCol:     order.Uint32(rec[12:]),
		})
	}
	return records
}

func decodeCoreRelos(order binary.ByteOrder, section extRecordSection) []CoreRelo {
	records := make([]CoreRelo, 0, len(section.records)/section.recSize)
	for i := 0; i < len(section.records); i += section.recSize {
		rec := section.records[i:]
		records = append(records, CoreRelo{
			InsnOff:      order.Uint32(rec),
			TypeID:       order.Uint32(rec[4:]),
			AccessStrOff: order.Uint32(rec[8:]),
			Kind:         CoreReloKind(order.Uint32(rec[12:])),
		})
	}
	return records
}
