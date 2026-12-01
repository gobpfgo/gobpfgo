// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_object__elf_collect, bpf_object__init_btf, libbpf_needs_btf, kernel_needs_btf

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"strings"
	"syscall"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// bpfPointerSize is the size of a pointer in bytes on the BPF target, which
// the BTF of a BPF object assumes.
const bpfPointerSize = 8

// btfRequiredMsg is libbpf's message for an object that cannot be opened
// without its BTF.
const btfRequiredMsg = "BTF is required, but is missing or corrupted."

// initObjectBTF returns the object BTF of e, its .BTF section parsed, or nil
// when e has none or it does not parse. An object that needs its BTF, as
// libbpfNeedsBTF describes, fails instead: with ENOENT when the .BTF
// section is missing, and with the parse's errno when it or the .BTF.ext
// section does not parse. The error's Log holds libbpf's messages for the
// failure, one per line, the last one btfRequiredMsg, and nothing is
// printed.
//
// An object that does not need its BTF opens without it, and the open
// prints libbpf's warning for a .BTF section that does not parse. A .BTF.ext
// section that does not parse is dropped with libbpf's warning, and the
// object keeps its BTF; one without a .BTF, or whose .BTF does not parse, is
// dropped without a message. A dropped .BTF.ext is cleared from e, so the
// load finds no function, line or CO-RE records.
func initObjectBTF(e *objelf.Object) (*btf.Spec, error) {
	spec, errno, msgs := parseObjectBTF(e)
	if errno != 0 && libbpfNeedsBTF(e) {
		return nil, &Error{
			Op:    "bpf_object__open",
			Errno: errno,
			Log:   strings.Join(append(msgs, btfRequiredMsg), "\n"),
		}
	}
	for _, msg := range msgs {
		prWarn("%s\n", msg)
	}
	return spec, nil
}

// parseObjectBTF parses the .BTF and .BTF.ext sections of e in that order,
// as objectBTFSections finds them, and returns the BTF, with the BPF
// target's 8-byte pointers whatever its types say, or nil, the errno of
// the last section that did not parse, ENOENT without a .BTF section, or 0,
// and libbpf's warnings for the sections that did not parse, without their
// newline. e keeps the sections it uses: a .BTF.ext the object does not
// keep is cleared.
func parseObjectBTF(e *objelf.Object) (*btf.Spec, syscall.Errno, []string) {
	e.BTF, e.BTFExt = objectBTFSections(e)
	if e.BTF == nil {
		e.BTFExt = nil
		return nil, unix.ENOENT, nil
	}
	spec, err := btf.Parse(e.BTF, e.ByteOrder)
	if err != nil {
		e.BTFExt = nil
		errno := errnoFromError(err)
		return nil, errno, []string{fmt.Sprintf("Error loading ELF section %s: %s.", ".BTF", libbpfErrstr(errno))}
	}
	// 8 is a valid size, and libbpf ignores the setter's result here too.
	_ = spec.SetPointerSize(bpfPointerSize)
	if e.BTFExt == nil {
		return spec, 0, nil
	}
	if _, err := btf.ParseExt(e.BTFExt, spec); err != nil {
		e.BTFExt = nil
		errno := errnoFromError(err)
		return spec, errno, []string{fmt.Sprintf("Error loading ELF section %s: %s. Ignored and continue.", ".BTF.ext", libbpfErrstr(errno))}
	}
	return spec, 0, nil
}

// objectBTFSections returns the bytes of e's .BTF and .BTF.ext sections as
// bpf_object__elf_collect takes them: from the last section of each name
// that ignoreElfSection does not pass over, so the bytes of a section of the
// SHT_STRTAB or SHT_LLVM_ADDRSIG type are not the object's BTF. A missing
// section is nil and an empty one is empty but not nil.
func objectBTFSections(e *objelf.Object) (btfData, extData []byte) {
	for i := 1; i < len(e.Sections); i++ {
		sec := &e.Sections[i]
		if ignoreElfSection(sec) {
			continue
		}
		switch sec.Name {
		case ".BTF":
			btfData = nonNilBytes(sec.Data)
		case ".BTF.ext":
			extData = nonNilBytes(sec.Data)
		}
	}
	return btfData, extData
}

// nonNilBytes returns b, or an empty slice for nil, so a section without
// data still counts as present.
func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// libbpfNeedsBTF reports whether the open of e fails without its BTF: when e
// has a .maps section, whose map definitions are BTF, or a struct_ops
// section, as elfHasStructOps describes. libbpf also counts the object's
// externs, which it collects after the BTF, so at this point there are none.
func libbpfNeedsBTF(e *objelf.Object) bool {
	for i := 1; i < len(e.Sections); i++ {
		sec := &e.Sections[i]
		if sec.Name == mapsSec && !ignoreElfSection(sec) {
			return true
		}
	}
	return elfHasStructOps(e)
}

// objectHasStructOps reports whether the object's ELF holds a struct_ops
// section, as elfHasStructOps describes; kernel_needs_btf reads it, so the
// object's BTF is mandatory for the kernel too.
func objectHasStructOps(obj *BpfObject) bool {
	return obj != nil && obj.elf != nil && elfHasStructOps(obj.elf)
}

// elfHasStructOps reports whether e holds a struct_ops section, which
// libbpf records as efile.has_st_ops when it collects the sections: a
// non-empty, non-executable SHT_PROGBITS section named .struct_ops or
// .struct_ops.link, with or without a leading '?'. The section need not
// hold a variable.
func elfHasStructOps(e *objelf.Object) bool {
	for i := 1; i < len(e.Sections); i++ {
		if isStructOpsSection(&e.Sections[i]) {
			return true
		}
	}
	return false
}
