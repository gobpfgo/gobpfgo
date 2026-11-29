// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf_parse_hdr, btf_parse_layout_sec, btf_sanity_check, btf_validate_type, btf_validate_id, btf_validate_str

package btf

import (
	"bytes"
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
// the sections, as libbpf's parser does: the strings end inside the blob,
// the types end at or before the strings start and start 4-byte aligned,
// and a layout section of whole entries, unless its length is 0, starts
// 4-byte aligned at or after the end of the types and ends at or before
// the strings start. h.HdrLen is at most size. The error wraps EINVAL.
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
	case h.LayoutLen%layoutEntrySize != 0:
		return fmt.Errorf("btf: invalid BTF kind layout section: %w", syscall.EINVAL)
	}
	return nil
}

// sanityCheck validates the types the spec owns in ID order, as libbpf does
// when it creates a BTF, so no consumer follows a reference out of the
// table. Each type's names must be strings of the table and the types it
// refers to must be in the table; a FUNC must refer to a FUNC_PROTO. A
// FUNC_PROTO's return type is not checked, as libbpf does not check it.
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
