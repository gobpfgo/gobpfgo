// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: btf_parse_hdr, btf_parse_str_sec, btf_parse_layout_sec, btf_type_size_unknown, btf_sanity_check, btf_validate_type, btf_validate_id, btf_validate_str, struct btf_layout

package btf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"syscall"
)

// Offsets of the layout section fields in a header of builtHdrLen bytes or
// more, and the size of one layout entry, struct btf_layout.
const (
	hdrLayoutOff    = 24
	hdrLayoutLen    = 28
	layoutEntrySize = 4
)

// checkSections checks where the header h of a blob of size bytes places
// the sections, as libbpf's btf_parse_hdr does: the strings end inside the
// blob, the types end at or before the strings start and start 4-byte
// aligned, and a layout section, unless its length is 0, starts 4-byte
// aligned at or after the end of the types and ends at or before the
// strings start. parseLayoutSec checks that it holds whole entries, after
// the string section, as libbpf does. h.HdrLen is at most size. The error
// wraps EINVAL.
func checkSections(h Header, size int) error {
	typeEnd := uint64(h.TypeOff) + uint64(h.TypeLen)
	layoutEnd := uint64(h.LayoutOff) + uint64(h.LayoutLen)
	switch {
	case uint64(h.StrOff)+uint64(h.StrLen) > uint64(size)-uint64(h.HdrLen):
		return fmt.Errorf("btf: invalid BTF total size: %d: %w", size, syscall.EINVAL)
	case typeEnd > uint64(h.StrOff):
		return fmt.Errorf("btf: invalid BTF data sections layout: type data at %d + %d, strings data at %d + %d: %w",
			h.TypeOff, h.TypeLen, h.StrOff, h.StrLen, syscall.EINVAL)
	case h.TypeOff%4 != 0:
		return fmt.Errorf("btf: BTF type section is not aligned to 4 bytes: %w", syscall.EINVAL)
	case h.LayoutLen == 0:
		return nil
	case h.LayoutOff%4 != 0:
		return fmt.Errorf("btf: BTF layout section is not aligned to 4 bytes: %w", syscall.EINVAL)
	case uint64(h.LayoutOff) < typeEnd:
		return fmt.Errorf("btf: invalid BTF data sections layout: type data at %d + %d, layout data at %d + %d: %w",
			h.TypeOff, h.TypeLen, h.LayoutOff, h.LayoutLen, syscall.EINVAL)
	case layoutEnd > uint64(h.StrOff):
		return fmt.Errorf("btf: invalid BTF data sections layout: layout data at %d + %d, strings data at %d: %w",
			h.LayoutOff, h.LayoutLen, h.StrOff, syscall.EINVAL)
	}
	return nil
}

// maxStrOffset is libbpf's BTF_MAX_STR_OFFSET, the largest string offset
// its parser takes. It is not the uapi BTF_MAX_NAME_OFFSET, 0xffffff,
// which the kernel enforces.
const maxStrOffset = 0x7fffffff

// checkStrSec checks the string section strs as libbpf's btf_parse_str_sec
// does: the section of a split spec may be empty; otherwise it is not
// empty, its last offset is at most maxStrOffset and it ends with a NUL,
// and a spec that is not split starts it with the empty string. The error
// wraps EINVAL.
func checkStrSec(strs []byte, split bool) error {
	if split && len(strs) == 0 {
		return nil
	}
	if !strSecLenOK(uint64(len(strs))) || strs[len(strs)-1] != 0 {
		return fmt.Errorf("btf: invalid BTF string section: %w", syscall.EINVAL)
	}
	if !split && strs[0] != 0 {
		return fmt.Errorf("btf: malformed BTF string section, did you forget to provide base BTF?: %w", syscall.EINVAL)
	}
	return nil
}

// strSecLenOK reports whether n is a length libbpf's btf_parse_str_sec
// takes for a string section: not zero, and with its last offset at most
// maxStrOffset.
func strSecLenOK(n uint64) bool {
	return n != 0 && n-1 <= maxStrOffset
}

// layoutEntry is one entry of the kind layout section, struct btf_layout:
// the size of the one element that follows the record header of a type of
// its kind, the size of each of the type's vlen elements, and flags, which
// are unused. Entry i describes kind i.
type layoutEntry struct {
	infoSz uint8
	elemSz uint8
	flags  uint16
}

// parseLayoutSec returns the entries of the kind layout section layout, in
// order, as libbpf's btf_parse_layout_sec reads it: a section of a length
// that is not a whole number of entries wraps EINVAL. An empty section has
// no entries. Only the flags are in the blob's byte order; the sizes are
// bytes. The entries are checked when a record needs one, by sizeUnknown.
func parseLayoutSec(layout []byte, order binary.ByteOrder) ([]layoutEntry, error) {
	if len(layout) == 0 {
		return nil, nil
	}
	if len(layout)%layoutEntrySize != 0 {
		return nil, fmt.Errorf("btf: invalid BTF kind layout section: %w", syscall.EINVAL)
	}
	entries := make([]layoutEntry, len(layout)/layoutEntrySize)
	for i := range entries {
		b := layout[i*layoutEntrySize:]
		entries[i] = layoutEntry{infoSz: b[0], elemSz: b[1], flags: order.Uint16(b[2:])}
	}
	return entries, nil
}

// sizeUnknown returns the payload length, after the record header, of a
// type of kind with vlen elements that the parser does not model, from the
// kind layout entries layout, as libbpf's btf_type_size_unknown does: the
// entry's info_sz plus vlen times its elem_sz. A kind without an entry and
// an entry whose sizes are not multiples of 4 wrap EINVAL.
func sizeUnknown(kind Kind, vlen uint32, layout []layoutEntry) (uint64, error) {
	if int(kind) >= len(layout) {
		return 0, fmt.Errorf("btf: unsupported BTF_KIND: %d: %w", kind, syscall.EINVAL)
	}
	l := layout[kind]
	if l.infoSz%4 != 0 {
		return 0, fmt.Errorf("btf: unsupported info_sz %d for kind %d: %w", l.infoSz, kind, syscall.EINVAL)
	}
	if l.elemSz%4 != 0 {
		return 0, fmt.Errorf("btf: unsupported elem_sz %d for kind %d: %w", l.elemSz, kind, syscall.EINVAL)
	}
	return uint64(l.infoSz) + uint64(vlen)*uint64(l.elemSz), nil
}

// sanityCheck validates the types the spec owns in ID order, as libbpf does
// when it creates a BTF, so no consumer follows a reference out of the
// table. Each type's names must be strings of the table and the types it
// refers to must be in the table; a FUNC must refer to a FUNC_PROTO, and a
// FUNC_PROTO's return type must be in the table like its parameters'. A
// LOC_PARAM's size is not checked. A type of a kind past KindMax, which the
// parse sized from the kind layout section, has only its name checked.
// The first failure is returned with libbpf's message, wrapping EINVAL. The
// checks read the records; they decode no type.
func (s *Spec) sanityCheck() error {
	c := newChecker(s)
	for i := 1; i < len(s.types); i++ {
		if err := c.validateRecord(s.recordAt(i), s.idOf(i)); err != nil {
			return err
		}
	}
	return nil
}

// checker runs the sanity check on the records of a spec. It answers the
// common cases, a name inside a table that ends with a NUL and a type ID
// inside the table, without a call, and leaves the rest and the errors to
// the spec's validate methods.
type checker struct {
	s       *Spec
	typeCnt uint32
	// strEnd is the length of the string table when every offset inside
	// it starts a terminated string: the table ends with a NUL and the
	// spec is not split. It is 0 otherwise.
	strEnd uint32
}

func newChecker(s *Spec) *checker {
	c := &checker{s: s, typeCnt: s.TypeCnt()}
	if strs := s.Strings; s.base == nil && len(strs) > 0 && strs[len(strs)-1] == 0 {
		c.strEnd = uint32(len(strs))
	}
	return c
}

// str checks that off, the what of type ctxID, is a string of the table.
func (c *checker) str(off uint32, what string, ctxID uint32) error {
	if off < c.strEnd {
		return nil
	}
	return c.s.validateStr(off, what, ctxID)
}

// id checks that id, which type ctxID refers to, is in the table.
func (c *checker) id(id, ctxID uint32) error {
	if id < c.typeCnt {
		return nil
	}
	return c.s.validateID(id, ctxID)
}

// validateRecord checks the names of type id, whose record is r, and the
// type IDs it refers to.
func (c *checker) validateRecord(r record, id uint32) error {
	if err := c.str(r.nameOff(), "type name", id); err != nil {
		return err
	}

	const p = recordHdrLen
	switch r.kind() {
	case KindPtr, KindTypedef, KindVolatile, KindConst, KindRestrict, KindVar, KindDeclTag, KindTypeTag:
		return c.id(r.sizeOrType(), id)
	case KindArray:
		if err := c.id(r.word(p), id); err != nil {
			return err
		}
		return c.id(r.word(p+4), id)
	case KindStruct, KindUnion:
		for j := range r.vlen() {
			off := p + 12*j
			if err := c.str(r.word(off), "field name", id); err != nil {
				return err
			}
			if err := c.id(r.word(off+4), id); err != nil {
				return err
			}
		}
	case KindEnum:
		for j := range r.vlen() {
			if err := c.str(r.word(p+8*j), "enum name", id); err != nil {
				return err
			}
		}
	case KindEnum64:
		for j := range r.vlen() {
			if err := c.str(r.word(p+12*j), "enum name", id); err != nil {
				return err
			}
		}
	case KindFunc:
		return c.s.validateFunc(id, r.sizeOrType())
	case KindFuncProto:
		if err := c.id(r.sizeOrType(), id); err != nil {
			return err
		}
		for j := range r.vlen() {
			off := p + 8*j
			if err := c.str(r.word(off), "param name", id); err != nil {
				return err
			}
			if err := c.id(r.word(off+4), id); err != nil {
				return err
			}
		}
	case KindDatasec:
		for j := range r.vlen() {
			if err := c.id(r.word(p+12*j), id); err != nil {
				return err
			}
		}
	case KindLocProto:
		for j := range r.vlen() {
			if err := c.id(r.word(p+4*j), id); err != nil {
				return err
			}
		}
	case KindLocSec:
		for j := range r.vlen() {
			off := p + 12*j
			if err := c.id(r.word(off), id); err != nil {
				return err
			}
			if err := c.id(r.word(off+4), id); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateFunc checks that the FUNC id refers to protoID, a FUNC_PROTO in
// the table.
func (s *Spec) validateFunc(id, protoID uint32) error {
	if err := s.validateID(protoID, id); err != nil {
		return err
	}
	if s.TypeKind(protoID) != KindFuncProto {
		return fmt.Errorf("btf: type [%d]: referenced type [%d] is not FUNC_PROTO: %w", id, protoID, syscall.EINVAL)
	}
	return nil
}

// validateStr checks that off, the what of type ctxID, is a string of the
// table.
func (s *Spec) validateStr(off uint32, what string, ctxID uint32) error {
	if !s.hasString(off) {
		return fmt.Errorf("btf: type [%d]: invalid %s (string offset %d): %w", ctxID, what, off, syscall.EINVAL)
	}
	return nil
}

// hasString reports whether String returns a string for off, without
// copying it.
func (s *Spec) hasString(off uint32) bool {
	strs := s.Strings
	switch {
	case s.base != nil && off < s.startStrOff:
		return s.base.hasString(off)
	case s.base != nil:
		off -= s.startStrOff
	case off == 0:
		return true
	}
	return int(off) < len(strs) && bytes.IndexByte(strs[off:], 0) >= 0
}

// validateID checks that id, which type ctxID refers to, is in the table.
func (s *Spec) validateID(id, ctxID uint32) error {
	if id >= s.TypeCnt() {
		return fmt.Errorf("btf: type [%d]: invalid referenced type ID %d: %w", ctxID, id, syscall.EINVAL)
	}
	return nil
}
