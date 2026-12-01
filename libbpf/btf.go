// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/btf.c
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: btf__new, btf__parse, btf__parse_elf, btf_parse_elf, btf_find_elf_sections, btf__type_cnt, btf__raw_data, btf__free, bpf_object__btf, btf__dedup, struct btf_dedup_opts

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	stdelf "debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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
// /sys/kernel/btf/vmlinux, in either byte order, or a 32-bit or 64-bit ELF
// object with a .BTF section, whose DATASEC sizes are filled in from the ELF
// sections.
//
// The table's pointer size, which the dumps and the CO-RE relocation use
// for a pointer's size and alignment, is 4 bytes for a 32-bit ELF object
// and 8 for a 64-bit one, whatever its long. Raw BTF has the size of its
// first 4- or 8-byte integer named long or unsigned long, in any of C's
// spellings, or none without one, in which case a pointer's size and
// alignment are the host's 8 bytes.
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
// BtfParse describes, and fills in an ELF object's DATASEC sizes from its
// sections.
func parseBTFFile(path string) (*btf.Spec, error) {
	file := parseBTFFileAsIs(path)
	if file.err != nil {
		return nil, file.err
	}
	if file.sectionSizes == nil {
		return file.spec, nil
	}
	if err := file.spec.FixupDatasecSizes(file.sectionSizes); err != nil {
		return nil, &Error{Op: "btf__parse", Errno: unix.EINVAL, Path: path, Log: err.Error()}
	}
	return file.spec, nil
}

// btfFile is a BTF file parsed as libbpf's btf__parse parses it.
type btfFile struct {
	// spec is the file's BTF, with an ELF object's DATASEC sizes as
	// written; nil when err is set.
	spec *btf.Spec
	// sectionSizes are the sizes of an ELF object's sections by name, nil
	// for raw BTF.
	sectionSizes map[string]uint32
	// err is the failure, with the errors BtfParse describes.
	err *Error
	// warn is the warning btf__parse prints for err, without its newline;
	// empty when it prints none or, for an ELF file, when the port cannot
	// tell which one libelf's refusal leads to, as elfHeaderWarning and
	// missingBTFFailure describe. The refusals of the BTF itself are
	// libbpf's debug messages or, for some, btf__new's warnings, which the
	// port does not print.
	warn string
}

// btfFileFailure returns the failed parse of the BTF file at path, with
// errno, the log BtfParse reports and the warning btf__parse prints.
func btfFileFailure(path string, errno unix.Errno, log, warn string) btfFile {
	return btfFile{err: &Error{Op: "btf__parse", Errno: errno, Path: path, Log: log}, warn: warn}
}

// parseBTFFileAsIs parses the BTF file at path as btf__parse does: raw BTF
// in either byte order, read whole, or else the .BTF section of an ELF
// object of either class, on its .BTF.base when it has one, read without the
// object's other sections, as parseELFBTFFile describes. Unlike BtfParse it
// keeps an ELF object's DATASEC sizes as written, as btf_parse_elf does.
func parseBTFFileAsIs(path string) btfFile {
	f, err := os.Open(path)
	if err != nil {
		return btfFileFailure(path, errnoFromError(err), err.Error(), "")
	}
	defer f.Close()

	head, err := readBTFFileHead(f)
	if err != nil {
		return btfFileFailure(path, unix.EIO, err.Error(), "")
	}
	order, ok := btfByteOrder(head)
	if !ok {
		return parseELFBTFFile(f, path, head)
	}
	data, err := readBTFFile(f)
	if err != nil {
		return btfFileFailure(path, unix.EIO, err.Error(), "")
	}
	spec, err := btf.Parse(data, order)
	if err != nil {
		return btfFileFailure(path, errnoFromError(err), err.Error(), "")
	}
	return btfFile{spec: spec}
}

// parseELFBTFFile parses the BTF of f, the file at path, which starts with
// head and not with the BTF magic, as an ELF object, from its section
// headers and BTF sections alone, as elf.ReadBTF reads them, so a vmlinux
// image with its debug information costs its headers and its BTF. The BTF's
// pointer size is the one elfPointerSize gives the object's class. A file
// that is not a 32-bit or 64-bit ELF object, or whose BTF sections cannot
// be read, is LIBBPF_ERRNO__FORMAT, and so is one with a BTF section that is
// not SHT_PROGBITS; one without a .BTF section fails as missingBTFFailure
// describes.
func parseELFBTFFile(f *os.File, path string, head []byte) btfFile {
	obj, err := elf.ReadBTF(f)
	switch {
	case err != nil:
		return btfFileFailure(path, libbpfErrnoFormat, err.Error(), elfHeaderWarning(path, head))
	case obj.BTFSectionErr != nil:
		return btfFileFailure(path, libbpfErrnoFormat, obj.BTFSectionErr.Error(), fmt.Sprintf("%s from %s", obj.BTFSectionErr, path))
	case obj.BTF == nil:
		return missingBTFFailure(path, head, obj)
	}
	spec, err := parseELFBTF(obj.BTF, obj.BTFBase, obj.ByteOrder)
	if err != nil {
		return btfFileFailure(path, errnoFromError(err), err.Error(), "")
	}
	// Both sizes are valid, and libbpf ignores the setter's result here too.
	_ = spec.SetPointerSize(elfPointerSize(obj.Class))
	sizes := make(map[string]uint32, len(obj.SectionSizes))
	for name, size := range obj.SectionSizes {
		sizes[name] = uint32(size)
	}
	return btfFile{spec: spec, sectionSizes: sizes}
}

// elfPointerSize returns the pointer size btf_parse_elf gives the BTF of an
// ELF object of class: 4 bytes for ELFCLASS32 and 8 for ELFCLASS64, the two
// classes elf.ReadBTF reads.
func elfPointerSize(class stdelf.Class) int {
	if class == stdelf.ELFCLASS32 {
		return 4
	}
	return 8
}

// elfHeaderWarning returns the warning btf_parse_elf prints for a file that
// is not raw BTF and that the port's ELF reader refuses, which starts with
// head: "failed to get EHDR from <path>" when libelf, which libbpf reads ELF
// files with, cannot read an ELF header from it either, as
// libelfReadsHeader decides, and "" otherwise, when libelf refuses the file
// in a later step, with one of btf_find_elf_sections' other warnings, which
// the port's reader does not tell apart.
func elfHeaderWarning(path string, head []byte) string {
	if libelfReadsHeader(head) {
		return ""
	}
	return fmt.Sprintf("failed to get EHDR from %s", path)
}

// libelfReadsHeader reports whether elfutils' libelf reads an ELF header
// from a file that starts with head, its first bytes up to a 64-bit header:
// an identification with the ELF magic, a known class and data encoding and
// the current version, and the rest of a header of that class. libelf takes
// any other file, an ar archive among them, as one of no known kind, which
// has no header.
func libelfReadsHeader(head []byte) bool {
	if len(head) < stdelf.EI_NIDENT || string(head[:len(stdelf.ELFMAG)]) != stdelf.ELFMAG {
		return false
	}
	if stdelf.Version(head[stdelf.EI_VERSION]) != stdelf.EV_CURRENT {
		return false
	}
	switch stdelf.Data(head[stdelf.EI_DATA]) {
	case stdelf.ELFDATA2LSB, stdelf.ELFDATA2MSB:
	default:
		return false
	}
	switch stdelf.Class(head[stdelf.EI_CLASS]) {
	case stdelf.ELFCLASS32:
		return len(head) >= elf32HeaderSize
	case stdelf.ELFCLASS64:
		return len(head) >= elf64HeaderSize
	}
	return false
}

// The sizes of the ELF header of each class, and the offset of e_shstrndx
// in each, its last field.
const (
	elf32HeaderSize  = 52
	elf64HeaderSize  = 64
	elf32ShstrndxOff = elf32HeaderSize - 2
	elf64ShstrndxOff = elf64HeaderSize - 2
)

// missingBTFFailure returns the failed parse of obj, the ELF file at path
// that starts with head and has no .BTF section, as
// btf_find_elf_sections and btf_parse_elf fail it: LIBBPF_ERRNO__FORMAT with
// "failed to get e_shstrndx" when it has no sections, and with "failed to
// get section(1) name" when it has more than the null section and its
// section names index is 0, where libelf finds no names, and otherwise
// ENODATA with "failed to find '.BTF' ELF section", each warning followed by
// path.
func missingBTFFailure(path string, head []byte, obj *elf.BTFFile) btfFile {
	switch {
	case obj.SectionCount == 0:
		return btfFileFailure(path, libbpfErrnoFormat, "no section names", fmt.Sprintf("failed to get e_shstrndx from %s", path))
	case obj.SectionCount > 1 && shstrndx(head, obj) == uint16(stdelf.SHN_UNDEF):
		return btfFileFailure(path, libbpfErrnoFormat, "section names index is 0", fmt.Sprintf("failed to get section(1) name from %s", path))
	}
	return btfFileFailure(path, unix.ENODATA, "no .BTF section", fmt.Sprintf("failed to find '%s' ELF section in %s", ".BTF", path))
}

// shstrndx returns e_shstrndx from head, the start of the ELF file obj,
// whose header elf.ReadBTF read, so head holds all of it.
func shstrndx(head []byte, obj *elf.BTFFile) uint16 {
	if obj.Class == stdelf.ELFCLASS32 {
		return obj.ByteOrder.Uint16(head[elf32ShstrndxOff:])
	}
	return obj.ByteOrder.Uint16(head[elf64ShstrndxOff:])
}

// parseELFBTF parses the .BTF section data of an ELF object in its byte
// order, as split BTF on top of its .BTF.base section, base, when it has
// one, as libbpf's btf_parse_elf does: the distilled base first, then the
// .BTF on it. A failure of either is returned as it is.
func parseELFBTF(data, base []byte, order binary.ByteOrder) (*btf.Spec, error) {
	if base == nil {
		return btf.Parse(data, order)
	}
	baseSpec, err := btf.Parse(base, order)
	if err != nil {
		return nil, fmt.Errorf(".BTF.base: %w", err)
	}
	return btf.ParseSplit(data, order, baseSpec)
}

// readBTFFileHead reads the first bytes of f, up to a 64-bit ELF header:
// enough for the BTF magic and for elfHeaderWarning. A read failure, such
// as reading a directory, and a file shorter than the magic are errors,
// which btf__parse returns as EIO.
func readBTFFileHead(f *os.File) ([]byte, error) {
	head := make([]byte, elf64HeaderSize)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("read %s: %v", f.Name(), err)
	}
	if n < 2 {
		return nil, errors.New("file is shorter than the BTF magic")
	}
	return head[:n], nil
}

// readBTFFile returns all of f, read from its start into a buffer of the
// size the file reports, as sysfs does for the kernel BTF. A read failure
// is EIO, as libbpf reports a short read.
func readBTFFile(f *os.File) ([]byte, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek %s: %v: %w", f.Name(), err, unix.EIO)
	}
	var buf bytes.Buffer
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		buf.Grow(int(info.Size()) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, fmt.Errorf("read %s: %v: %w", f.Name(), err, unix.EIO)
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
