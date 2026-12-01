// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf__parse_split, btf__new_split, btf_new, btf__find_by_name_kind_own

package btf

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// MergeSplit appends a module's split BTF types to the vmlinux base. The
// merged spec has the pointer size the module would have on top of base.
//
// The module type IDs start after the base types and the module's references
// already use those split IDs. The merged spec keeps the module string table;
// the type names are already resolved, so target matching never needs to
// resolve a base string through it. It holds a copy of every type of both,
// which it decodes. Dedup rejects the merged spec.
//
// A spec that holds a type of a kind past KindMax, which the parser sized
// from a kind layout section and keeps as raw bytes, is refused with an
// error wrapping EOPNOTSUPP: the type IDs in a raw payload are unknown, so
// the merged spec could not keep them right.
func MergeSplit(base, module *Spec) (*Spec, error) {
	if base == nil || module == nil {
		return nil, fmt.Errorf("btf: nil split BTF")
	}
	if len(base.types) == 0 || len(module.types) == 0 {
		return nil, fmt.Errorf("btf: empty split BTF")
	}
	for _, s := range []*Spec{base, module} {
		if id, kind, ok := s.findRawKind(); ok {
			return nil, fmt.Errorf("btf: merge split BTF: type %d has kind %d, past BTF_KIND_MAX: %w", id, kind, syscall.EOPNOTSUPP)
		}
	}

	baseCount := len(base.types) - 1
	types := append(base.AllTypes(), module.AllTypes()[1:]...)
	table := make([]*Type, len(types))
	for i := range types {
		if i > baseCount {
			types[i].ID = uint32(i)
		}
		table[i] = &types[i]
	}

	merged := &Spec{
		ByteOrder:   base.ByteOrder,
		Strings:     module.Strings,
		mergedSplit: true,
	}
	merged.ptrSz.Store(mergedPointerSize(base, module))
	merged.setTable(table)
	return merged, nil
}

// mergedPointerSize returns the pointer size of MergeSplit's spec, as the
// module's would be on top of base: the module's own, set or guessed, or
// else the base's, or else none yet, for PointerSize to guess from the base
// types first, which the merged spec starts with.
func mergedPointerSize(base, module *Spec) int32 {
	if size := module.ptrSz.Load(); size > 0 {
		return size
	}
	return max(base.ptrSz.Load(), ptrSizeUnknown)
}

// ParseSplit decodes the split BTF data of a kernel module on top of base,
// the vmlinux BTF, as the kernel reports it for a module BTF object, or the
// .BTF of an ELF object on top of its distilled .BTF.base.
//
// The module's types continue the base type IDs and its string offsets
// continue the base string table, so a module type may refer to base types
// and names. The returned spec shares base instead of copying it: TypeByID
// and String resolve the base part through base, while the spec holds only
// the void placeholder and the module's own types, and Find searches only
// those.
// StartID returns the ID of the first own type. Raw returns nil, and the
// spec cannot be deduplicated or modified. data is checked as Parse checks
// a blob, with type IDs and string offsets that may be the base's, as
// libbpf's btf__new_split does: its string section may be empty, and
// without a kind layout section of its own its records are sized from the
// base's.
func ParseSplit(data []byte, order binary.ByteOrder, base *Spec) (*Spec, error) {
	if base == nil || len(base.types) == 0 {
		return nil, fmt.Errorf("btf: split BTF without a base")
	}
	return parseSpec(data, order, base)
}

// findRawKind returns the ID and kind of the first type the spec owns of a
// kind past KindMax, and false when there is none. It decodes no type.
func (s *Spec) findRawKind() (uint32, Kind, bool) {
	for i := 1; i < len(s.types); i++ {
		if kind := s.kindAt(i); kind > KindMax {
			return s.idOf(i), kind, true
		}
	}
	return 0, 0, false
}

// StartID returns the ID of the first type the spec owns: 1, or the type
// count of the base for a split spec.
func (s *Spec) StartID() uint32 {
	if s.base != nil {
		return s.startID
	}
	return 1
}
