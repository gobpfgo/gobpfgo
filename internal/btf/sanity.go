// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf_parse_hdr, btf_parse_layout_sec, btf_sanity_check, btf_validate_type, btf_validate_id, btf_validate_str, btf__type_cnt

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

// typeCnt returns the number of type IDs the spec resolves, the void type
// and a split spec's base types included.
func (s *Spec) typeCnt() uint32 {
	if s.base != nil {
		return s.startID + uint32(len(s.Types)-1)
	}
	return uint32(len(s.Types))
}

// sanityCheck validates the types the spec owns in ID order, as libbpf does
// when it creates a BTF, so no consumer follows a reference out of the
// table. Each type's names must be strings of the table and the types it
// refers to must be in the table; a FUNC must refer to a FUNC_PROTO. A
// FUNC_PROTO's return type is not checked, as libbpf does not check it.
// The first failure is returned with libbpf's message, wrapping EINVAL.
func (s *Spec) sanityCheck() error {
	for i := 1; i < len(s.Types); i++ {
		if err := s.validateType(&s.Types[i]); err != nil {
			return err
		}
	}
	return nil
}

// validateType checks t's names and the type IDs it refers to.
func (s *Spec) validateType(t *Type) error {
	if err := s.validateStr(t.NameOff, "type name", t.ID); err != nil {
		return err
	}

	switch t.Kind {
	case KindPtr, KindTypedef, KindVolatile, KindConst, KindRestrict, KindVar, KindDeclTag, KindTypeTag:
		return s.validateID(t.SizeOrType, t.ID)
	case KindArray:
		if err := s.validateID(t.Array.Type, t.ID); err != nil {
			return err
		}
		return s.validateID(t.Array.IndexType, t.ID)
	case KindStruct, KindUnion:
		for _, m := range t.Members {
			if err := s.validateNamedRef(m.NameOff, "field name", m.Type, t.ID); err != nil {
				return err
			}
		}
	case KindEnum:
		for _, e := range t.Enums {
			if err := s.validateStr(e.NameOff, "enum name", t.ID); err != nil {
				return err
			}
		}
	case KindEnum64:
		for _, e := range t.Enum64s {
			if err := s.validateStr(e.NameOff, "enum name", t.ID); err != nil {
				return err
			}
		}
	case KindFunc:
		return s.validateFunc(t)
	case KindFuncProto:
		for _, p := range t.Params {
			if err := s.validateNamedRef(p.NameOff, "param name", p.Type, t.ID); err != nil {
				return err
			}
		}
	case KindDatasec:
		for _, v := range t.DataSec {
			if err := s.validateID(v.Type, t.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateNamedRef checks a member's or a parameter's name, then its type.
func (s *Spec) validateNamedRef(nameOff uint32, what string, id, ctxID uint32) error {
	if err := s.validateStr(nameOff, what, ctxID); err != nil {
		return err
	}
	return s.validateID(id, ctxID)
}

// validateFunc checks that the FUNC t refers to a FUNC_PROTO in the table.
func (s *Spec) validateFunc(t *Type) error {
	if err := s.validateID(t.SizeOrType, t.ID); err != nil {
		return err
	}
	proto, err := s.TypeByID(t.SizeOrType)
	if err != nil {
		return err
	}
	if proto.Kind != KindFuncProto {
		return fmt.Errorf("btf: type [%d]: referenced type [%d] is not FUNC_PROTO: %w", t.ID, t.SizeOrType, syscall.EINVAL)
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
	if id >= s.typeCnt() {
		return fmt.Errorf("btf: type [%d]: invalid referenced type ID %d: %w", ctxID, id, syscall.EINVAL)
	}
	return nil
}
