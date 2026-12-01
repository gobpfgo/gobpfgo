// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf__new, btf__parse, btf__parse_elf, btf_parse_elf, btf_find_elf_sections, btf__type_cnt, btf__raw_data, btf__free, bpf_object__btf, btf__dedup, struct btf_dedup_opts

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// Btf is a parsed BTF type table. The dump and future BTF APIs take it as the
// type source. A Btf returned by BpfObjectBTF is owned by the object and must
// not be freed by the caller.
type Btf struct {
	spec *btf.Spec
}

// BtfNew parses a raw BTF blob, such as the contents of .BTF or
// /sys/kernel/btf/vmlinux.
func BtfNew(data []byte) (*Btf, error) {
	if len(data) == 0 {
		return nil, &Error{Op: "btf__new", Errno: unix.EINVAL}
	}
	spec, err := btf.Parse(data, binary.NativeEndian)
	if err != nil {
		return nil, &Error{Op: "btf__new", Errno: errnoFromError(err), Log: err.Error()}
	}
	return &Btf{spec: spec}, nil
}

// BtfParse parses a BTF file: a raw BTF blob, such as
// /sys/kernel/btf/vmlinux, in either byte order, or an ELF object with a
// .BTF section, whose DATASEC sizes are filled in from the ELF sections.
//
// An ELF object with a .BTF.base section, the distilled base BTF that
// pahole writes for a kernel module, has it parsed first and its .BTF
// parsed as split BTF on top of it, as libbpf's btf__parse_elf does
// without a base: the distilled base stays the table's base, so BtfTypeCnt
// counts its types and the .BTF's, and a .BTF type may refer to the base's
// types and strings. The distilled base is only parsed, never relocated
// against the running kernel's BTF, as libbpf's btf__relocate would for
// btf__parse_elf_split, which is not ported: no caller here has a real base
// to relocate against.
//
// A file that cannot be opened returns the open errno, such as ENOENT, and
// one that cannot be read, or is shorter than the 2-byte BTF magic, returns
// EIO. A file without the BTF magic is read as ELF: one that is not an ELF
// object returns libbpf's LIBBPF_ERRNO__FORMAT (4001), and so does one with
// a .BTF, .BTF.ext or .BTF.base section that is not SHT_PROGBITS, whose
// Error.Log names the first such section, as libbpf's btf_find_elf_sections
// does; an ELF object without a .BTF section returns ENODATA. BTF that does
// not parse returns EINVAL.
func BtfParse(path string) (*Btf, error) {
	spec, err := parseBTFFile(path)
	if err != nil {
		return nil, err
	}
	return &Btf{spec: spec}, nil
}

// parseBTFFile reads and parses the BTF file at path with the errors
// BtfParse describes.
func parseBTFFile(path string) (*btf.Spec, error) {
	const op = "btf__parse"

	data, err := readBTFFile(path)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Path: path, Log: err.Error()}
	}
	if len(data) < 2 {
		return nil, &Error{Op: op, Errno: unix.EIO, Path: path, Log: "file is shorter than the BTF magic"}
	}
	if order, ok := btfByteOrder(data); ok {
		spec, err := btf.Parse(data, order)
		if err != nil {
			return nil, &Error{Op: op, Errno: errnoFromError(err), Path: path, Log: err.Error()}
		}
		return spec, nil
	}

	obj, err := elf.OpenBytes(data)
	if err != nil {
		return nil, &Error{Op: op, Errno: libbpfErrnoFormat, Path: path, Log: err.Error()}
	}
	if obj.BTFSectionErr != nil {
		return nil, &Error{Op: op, Errno: libbpfErrnoFormat, Path: path, Log: obj.BTFSectionErr.Error()}
	}
	if len(obj.BTF) == 0 {
		return nil, &Error{Op: op, Errno: unix.ENODATA, Path: path, Log: "no .BTF section"}
	}
	spec, err := parseELFBTF(obj)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Path: path, Log: err.Error()}
	}
	if err := spec.FixupDatasecSizes(sectionSizes(obj)); err != nil {
		return nil, &Error{Op: op, Errno: unix.EINVAL, Path: path, Log: err.Error()}
	}
	return spec, nil
}

// parseELFBTF parses the .BTF section of obj in the object's byte order,
// as split BTF on top of its .BTF.base section when it has one, as libbpf's
// btf_parse_elf does: the distilled base first, then the .BTF on it. A
// failure of either is returned as it is.
func parseELFBTF(obj *elf.Object) (*btf.Spec, error) {
	if obj.BTFBase == nil {
		return btf.Parse(obj.BTF, obj.ByteOrder)
	}
	base, err := btf.Parse(obj.BTFBase, obj.ByteOrder)
	if err != nil {
		return nil, fmt.Errorf(".BTF.base: %w", err)
	}
	return btf.ParseSplit(obj.BTF, obj.ByteOrder, base)
}

// readBTFFile returns the contents of path, read into a buffer of the size
// the file reports, as sysfs does for the kernel BTF. An open failure keeps
// its errno; a read failure, such as reading a directory, is EIO, as libbpf
// reports a short read.
func readBTFFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var buf bytes.Buffer
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		buf.Grow(int(info.Size()) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, fmt.Errorf("read %s: %v: %w", path, err, unix.EIO)
	}
	return buf.Bytes(), nil
}

// btfByteOrder reports whether data starts with the BTF magic in either
// byte order, and returns the byte order the blob is in.
func btfByteOrder(data []byte) (binary.ByteOrder, bool) {
	switch {
	case binary.LittleEndian.Uint16(data) == btfMagic:
		return binary.LittleEndian, true
	case binary.BigEndian.Uint16(data) == btfMagic:
		return binary.BigEndian, true
	}
	return nil, false
}

// BtfTypeCnt returns the number of types, including the void type at id 0.
func BtfTypeCnt(b *Btf) int {
	if b == nil || b.spec == nil {
		return 0
	}
	return int(b.spec.TypeCnt())
}

// BtfRawData returns the raw blob of b, in b's byte order, as libbpf's
// btf__raw_data does: for a table BtfNew read, or BtfParse read from a raw
// BTF file, and nothing changed since, the bytes it was given, and after
// BtfDedup the blob the deduplication rebuilt. It is the table's own slice,
// not a copy: the caller must not modify it, and a later BtfDedup replaces
// it with a new one rather than changing it.
//
// For an ELF object BtfParse fills in the DATASEC sizes from the ELF
// sections, which libbpf's btf__parse_elf leaves as they are, so the blob
// has those sizes. Split BTF, the .BTF of an ELF object with a .BTF.base,
// gives its own blob: only the split types and strings, whose type IDs and
// string offsets continue the base's, which is not loadable alone. For the
// BTF of an object, from BpfObjectBTF, it is the object's blob.
//
// It returns EINVAL for a nil or freed b.
func BtfRawData(b *Btf) ([]byte, error) {
	if b == nil || b.spec == nil {
		return nil, &Error{Op: "btf__raw_data", Errno: unix.EINVAL}
	}
	return b.spec.RawData(), nil
}

// BtfFree releases the table. It is nil-safe and idempotent. A table borrowed
// from an object must not be freed.
func BtfFree(b *Btf) {
	if b == nil {
		return
	}
	b.spec = nil
}

// BtfDedupOpts are the options of BtfDedup. A nil *BtfDedupOpts is the
// zero value.
type BtfDedupOpts struct {
	// Ext is the .BTF.ext section that goes with the BTF, in either byte
	// order, or nil. BtfDedup keeps the strings its records reference and
	// rewrites their type IDs and string offsets in place, in Ext's own
	// byte order, so Ext stays valid for the deduplicated BTF.
	Ext []byte
}

// BtfDedup removes duplicate types from b, renumbers the types that stay
// and rebuilds the string table, in place.
//
// Types that describe the same C type are merged into the first of them,
// including struct and union graphs with cycles, as compilation units that
// each describe the types they use repeat them. A struct or union forward
// declaration is resolved to the full struct or union of that name when a
// type graph comparison links them or the name is unambiguous, and an enum
// forward declaration to the full enum. VAR and DATASEC types are never
// merged. The types that stay keep their order, every type ID in b and in
// opts.Ext is rewritten, and BtfTypeCnt reports the new count. The string
// table is rebuilt from the strings the types and opts.Ext reference, in
// the order they are referenced, unless its strings are already unique, as
// after an earlier BtfDedup, which keeps it. A kind layout section is kept
// after the types.
//
// It fails with EINVAL for a nil or freed b and for a malformed opts.Ext or
// one whose records name a type past the table, ELOOP for a reference
// cycle that does not go through a struct, union or typedef, and
// EOPNOTSUPP for split BTF, which has a base BTF, and for a BTF header with
// fields past the ones the port knows. A failure may leave b and opts.Ext
// partly rewritten; discard both.
//
// The BTF of an object, from BpfObjectBTF, is the object's own: its maps
// and programs keep the type IDs from before, so deduplicating it before
// BpfObjectLoad breaks the load.
func BtfDedup(b *Btf, opts *BtfDedupOpts) error {
	const op = "btf__dedup"

	if b == nil || b.spec == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	var dedupOpts *btf.DedupOpts
	if opts != nil {
		dedupOpts = &btf.DedupOpts{Ext: opts.Ext}
	}
	if _, err := b.spec.Dedup(dedupOpts); err != nil {
		return &Error{Op: op, Errno: errnoFromError(err), Log: err.Error()}
	}
	return nil
}

// BpfObjectBTF returns the object's parsed BTF table, or nil for an object
// opened without BTF, as BpfObjectOpenFile describes, and after
// BpfObjectClose. The descriptor is borrowed: the caller must not free it
// and must not use it after BpfObjectClose.
func BpfObjectBTF(obj *BpfObject) *Btf {
	if obj == nil || obj.btf == nil {
		return nil
	}
	return &Btf{spec: obj.btf}
}

// btfSpec returns the underlying spec for the dump implementation.
func (b *Btf) btfSpec() (*btf.Spec, error) {
	if b == nil || b.spec == nil {
		return nil, &Error{Op: "btf", Errno: unix.EINVAL}
	}
	return b.spec, nil
}
