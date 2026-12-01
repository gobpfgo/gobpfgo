// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: determine_ptr_size, btf_ptr_sz, btf__pointer_size, btf__set_pointer_size

package btf

import (
	"fmt"
	"slices"
	"syscall"
)

// HostPointerSize is the size of a pointer in bytes on the architecture
// the package is built for, as C's sizeof(void *) is the compiler target's:
// 8 on the 64-bit architectures the loader supports.
const HostPointerSize = 4 << (^uintptr(0) >> 63)

// The states of Spec.ptrSz other than a size: not known yet, so
// PointerSize guesses it, and guessed without a result.
const (
	ptrSizeUnknown int32 = 0
	ptrSizeNone    int32 = -1
)

// longAliases are the spellings of C's long and unsigned long whose size
// PointerSize takes as the pointer size.
var longAliases = []string{
	"long",
	"long int",
	"int long",
	"unsigned long",
	"long unsigned",
	"unsigned long int",
	"unsigned int long",
	"long unsigned int",
	"long int unsigned",
	"int unsigned long",
	"int long unsigned",
}

// PointerSize returns the size of a pointer in bytes that the spec assumes,
// 4 or 8, or 0 when it does not know one.
//
// A spec built with NewSpec or NewEmpty assumes HostPointerSize, and
// SetPointerSize sets the size, as a BTF file parse does from an ELF
// file's class and the object open does with 8. A parsed spec without
// either guesses it on the first call and keeps the guess: the size of its
// first integer of 4 or 8 bytes named long or unsigned long, in any of C's
// spellings, a split spec's base types first, or, for a split spec whose
// base already has a pointer size, the base's. It is 0 when there is no
// such integer.
//
// It is safe for concurrent use.
func (s *Spec) PointerSize() int {
	size := s.ptrSz.Load()
	if size == ptrSizeUnknown {
		s.ptrSz.CompareAndSwap(ptrSizeUnknown, s.guessPointerSize())
		size = s.ptrSz.Load()
	}
	if size < 0 {
		return 0
	}
	return int(size)
}

// PointerSizeOrHost returns PointerSize, or HostPointerSize when that is 0:
// the size of a pointer type in SizeOf, AlignOf and the dumps.
func (s *Spec) PointerSizeOrHost() int {
	if size := s.PointerSize(); size != 0 {
		return size
	}
	return HostPointerSize
}

// SetPointerSize sets the size of a pointer in bytes that the spec assumes.
// Only 4 and 8 are valid: any other size fails with an error wrapping
// EINVAL and leaves the spec as it was.
func (s *Spec) SetPointerSize(size int) error {
	if size != 4 && size != 8 {
		return fmt.Errorf("btf: pointer size %d: %w", size, syscall.EINVAL)
	}
	s.ptrSz.Store(int32(size))
	return nil
}

// guessPointerSize returns the pointer size PointerSize guesses for a spec
// that has none, or ptrSizeNone when it finds none. It decodes only the
// integer types.
func (s *Spec) guessPointerSize() int32 {
	if s.base != nil {
		if size := s.base.ptrSz.Load(); size > 0 {
			return size
		}
	}
	for id := uint32(1); id < s.TypeCnt(); id++ {
		if s.TypeKind(id) != KindInt {
			continue
		}
		t := s.Type(id)
		if t.SizeOrType != 4 && t.SizeOrType != 8 {
			continue
		}
		if slices.Contains(longAliases, t.Name) {
			return int32(t.SizeOrType)
		}
	}
	return ptrSizeNone
}
