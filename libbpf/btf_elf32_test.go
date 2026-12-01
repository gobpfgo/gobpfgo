// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// The type IDs of sampleBTF.
const (
	sampleInt uint32 = iota + 1
	sampleChar
	samplePtr
	sampleArray
	sampleLongLong
	sampleLong
	sampleStruct
	sampleTypedef
)

// sampleBTF returns the raw BTF, in the host's byte order, of struct
// core_ptr_sample of core_ptr.bpf.c as a 32-bit target lays it out, with
// 4-byte pointers and long: int id at 0, char *name at 4, char *names[3]
// at 8, long long when at 20 and long len at 28, 32 bytes in all, and the
// typedef core_ptr_sample_t of it.
func sampleBTF(t *testing.T) []byte {
	t.Helper()

	b := newTestBTF()
	b.signedInt("int", 4)
	b.signedInt("char", 1)
	b.ref("", btf.KindPtr, sampleChar)
	b.add("", btf.Type{Kind: btf.KindArray, Array: &btf.Array{Type: samplePtr, IndexType: sampleInt, Nelems: 3}})
	b.signedInt("long long", 8)
	b.signedInt("long", 4)
	members := []btf.Member{
		{NameOff: b.str("id"), Type: sampleInt, Offset: 0},
		{NameOff: b.str("name"), Type: samplePtr, Offset: 4 * 8},
		{NameOff: b.str("names"), Type: sampleArray, Offset: 8 * 8},
		{NameOff: b.str("when"), Type: sampleLongLong, Offset: 20 * 8},
		{NameOff: b.str("len"), Type: sampleLong, Offset: 28 * 8},
	}
	b.add("core_ptr_sample", btf.Type{Kind: btf.KindStruct, Vlen: uint32(len(members)), SizeOrType: 32, Members: members})
	b.ref("core_ptr_sample_t", btf.KindTypedef, sampleStruct)
	return b.spec(t).Raw()
}

// btfSectionAlign is the alignment of the sections of the test ELF files.
const btfSectionAlign = 4

// elf64File returns a 64-bit relocatable EM_BPF file whose only sections,
// after the null section, are a .BTF holding blob and the .shstrtab, as
// elf.Marshal writes it.
func elf64File(t *testing.T, blob []byte) []byte {
	t.Helper()

	out := objelf.Output{Sections: []objelf.OutputSection{
		{Name: ".BTF", Type: elf.SHT_PROGBITS, Addralign: btfSectionAlign, Data: blob},
		{Name: ".shstrtab", Type: elf.SHT_STRTAB, Addralign: 1},
	}}
	data, err := objelf.Marshal(&out)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return data
}

// elf32SectionHeaderSize is the size of an Elf32_Shdr.
const elf32SectionHeaderSize = 40

// elfSection is an SHT_PROGBITS section of a test ELF file.
type elfSection struct {
	name string
	data []byte
}

// elf32BTFFile returns elf32File of a .BTF section holding blob.
func elf32BTFFile(blob []byte) []byte {
	return elf32File(elfSection{".BTF", blob})
}

// elf32File returns a little-endian ELFCLASS32 relocatable EM_BPF file
// whose sections, after the null section, are sections and the .shstrtab:
// the header, the sections' bytes and the section header table, each at a
// 4-byte boundary. Its class alone keeps the object open and the linker
// from taking it.
func elf32File(sections ...elfSection) []byte {
	names := []byte{0}
	nameOffs := make([]uint32, len(sections)+1)
	for i, s := range sections {
		nameOffs[i] = uint32(len(names))
		names = append(append(names, s.name...), 0)
	}
	nameOffs[len(sections)] = uint32(len(names))
	names = append(names, ".shstrtab\x00"...)
	sections = append(slices.Clone(sections), elfSection{".shstrtab", names})

	b := make([]byte, elf32HeaderSize)
	headers := make([]byte, elf32SectionHeaderSize)
	for i, s := range sections {
		off := roundup(len(b), btfSectionAlign)
		b = append(b, make([]byte, off-len(b))...)
		b = append(b, s.data...)
		typ := elf.SHT_PROGBITS
		if i == len(sections)-1 {
			typ = elf.SHT_STRTAB
		}
		// sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
		// sh_link, sh_info, sh_addralign and sh_entsize.
		for _, word := range []uint32{nameOffs[i], uint32(typ), 0, 0, uint32(off), uint32(len(s.data)), 0, 0, btfSectionAlign, 0} {
			headers = binary.LittleEndian.AppendUint32(headers, word)
		}
	}
	shoff := roundup(len(b), btfSectionAlign)
	b = append(b, make([]byte, shoff-len(b))...)
	b = append(b, headers...)
	copy(b, appendELF32Header(nil, uint32(shoff), uint16(len(sections)+1), uint16(len(sections))))
	return b
}

// appendELF32Header appends an Elf32_Ehdr of a little-endian relocatable
// EM_BPF file with no program headers and shnum sections, the null one
// included, whose headers start at shoff.
func appendELF32Header(b []byte, shoff uint32, shnum, shstrndx uint16) []byte {
	var ident [elf.EI_NIDENT]byte
	copy(ident[:], elf.ELFMAG)
	ident[elf.EI_CLASS] = byte(elf.ELFCLASS32)
	ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	le := binary.LittleEndian
	b = append(b, ident[:]...)
	b = le.AppendUint16(b, uint16(elf.ET_REL))
	b = le.AppendUint16(b, uint16(elf.EM_BPF))
	b = le.AppendUint32(b, uint32(elf.EV_CURRENT))
	b = le.AppendUint32(b, 0) // e_entry
	b = le.AppendUint32(b, 0) // e_phoff
	b = le.AppendUint32(b, shoff)
	b = le.AppendUint32(b, 0) // e_flags
	b = le.AppendUint16(b, elf32HeaderSize)
	b = le.AppendUint16(b, 0) // e_phentsize
	b = le.AppendUint16(b, 0) // e_phnum
	b = le.AppendUint16(b, elf32SectionHeaderSize)
	b = le.AppendUint16(b, shnum)
	return le.AppendUint16(b, shstrndx)
}

// sampleFile is sampleBTF in one file format and what libbpf made of it:
// the pinned libbpf, linked into a scratch harness and run as root on
// 6.18, gave btf__pointer_size, btf__resolve_size and btf__align_of, the
// btf_dump__dump_type_data and btf_dump__dump_type output, and the
// instructions of core_ptr.bpf.o's handle_sample after bpf_object__prepare
// with the file as btf_custom_path.
type sampleFile struct {
	name string
	data func(t *testing.T, blob []byte) []byte
	// ptrSize is btf__pointer_size.
	ptrSize int
	// sizes and aligns are btf__resolve_size and btf__align_of of the
	// types from ID 1.
	sizes  []int64
	aligns []int
	dumps  []sampleDump
	decl   string
	// coreInsns are handle_sample's relocated instructions, in hex.
	coreInsns string
}

// sampleDump is one btf_dump__dump_type_data call on the first size bytes
// of sampleData's data for type id, with libbpf's text and return value.
type sampleDump struct {
	id   uint32
	size int
	text string
	ret  int
}

// sampleData returns the data of the dumps: the pointer 0x12345678, the
// array {0x1000, 0, 0x3000} of 4-byte pointers, and a core_ptr_sample of
// the 32-bit layout, id 7, name 0x2000, names {1, 0, 3}, when
// 0x0102030405060708 and len -5, all little-endian.
func sampleData(id uint32) []byte {
	le := binary.LittleEndian
	switch id {
	case samplePtr:
		return le.AppendUint64(nil, 0x12345678)
	case sampleArray:
		return le.AppendUint32(le.AppendUint32(le.AppendUint32(nil, 0x1000), 0), 0x3000)
	}
	b := le.AppendUint32(nil, 7)
	for _, word := range []uint32{0x2000, 1, 0, 3} {
		b = le.AppendUint32(b, word)
	}
	b = le.AppendUint64(b, 0x0102030405060708)
	return le.AppendUint32(b, uint32(0xfffffffb))
}

// The dumps of the 4-byte pointer layout, which the 32-bit ELF file and
// the raw file, whose long is 4 bytes, share.
var sampleDumps32 = []sampleDump{
	{samplePtr, 4, "(char *)0x12345678", 4},
	{sampleArray, 12, "(char *[3])[\n\t0x1000,\n\t0x0,\n\t0x3000,\n]", 12},
	{sampleTypedef, 32, "(core_ptr_sample_t){\n\t.id = (int)7,\n\t.name = (char *)0x2000,\n\t.names = (char *[3])[\n\t\t0x1,\n\t\t0x0,\n\t\t0x3,\n\t],\n\t.when = (long long)72623859790382856,\n\t.len = (long)-5,\n}", 32},
	{samplePtr, 8, "(char *)0x12345678", 4},
}

// sampleDecl32 is btf_dump__dump_type of the typedef with 4-byte pointers.
const sampleDecl32 = "struct core_ptr_sample {\n\tint id;\n\tchar *name;\n\tchar *names[3];\n\tlong long when;\n\tlong len;\n};\n\ntypedef struct core_ptr_sample core_ptr_sample_t;\n\n"

// The relocated handle_sample with 4-byte pointers: the two pointer loads
// shrink to 32 bits, at 4 and 12, the size of name is 4, len is at 28 and
// the struct is 32 bytes.
const sampleCoreInsns32 = "6112040000000000b7000000010000005502010000000000b70000000000000061110c000000000015010100000000004700000002000000b7010000040000000f10000000000000b70100001c0000000f10000000000000b7010000200000000f100000000000009500000000000000"

// sampleFiles are the three formats of sampleBTF: the 32-bit ELF file, the
// same BTF in a 64-bit one, whose class makes its pointers 8 bytes
// whatever its long, and the raw BTF, whose pointer size is its long's.
var sampleFiles = []sampleFile{
	{
		name:      "elf32",
		data:      func(_ *testing.T, blob []byte) []byte { return elf32BTFFile(blob) },
		ptrSize:   4,
		sizes:     []int64{4, 1, 4, 12, 8, 4, 32, 32},
		aligns:    []int{4, 1, 4, 4, 4, 4, 4, 4},
		dumps:     sampleDumps32,
		decl:      sampleDecl32,
		coreInsns: sampleCoreInsns32,
	},
	{
		name:    "elf64",
		data:    elf64File,
		ptrSize: 8,
		sizes:   []int64{4, 1, 8, 24, 8, 4, 32, 32},
		aligns:  []int{4, 1, 8, 8, 8, 4, 1, 1},
		dumps: []sampleDump{
			{samplePtr, 4, "", -int(unix.E2BIG)},
			{sampleArray, 12, "(char *[3])[\n\t0x1000,\n]", 24},
			{sampleTypedef, 32, "(core_ptr_sample_t){\n\t.id = (int)7,\n\t.name = (char *)0x100002000,\n\t.names = (char *[3])[\n\t\t0x1,\n\t\t0x506070800000003,\n\t\t0xfffffffb01020304,\n\t],\n\t.when = (long long)72623859790382856,\n\t.len = (long)-5,\n}", 32},
			{samplePtr, 8, "(char *)0x12345678", 8},
		},
		decl:      "struct core_ptr_sample {\n\tint id;\n\tchar *name;\n\tchar *names[3];\n\tlong long when;\n\tlong len;\n} __attribute__((packed));\n\ntypedef struct core_ptr_sample core_ptr_sample_t;\n\n",
		coreInsns: "7912040000000000b7000000010000005502010000000000b700000000000000791110000000000015010100000000004700000002000000b7010000080000000f10000000000000b70100001c0000000f10000000000000b7010000200000000f100000000000009500000000000000",
	},
	{
		name:      "raw",
		data:      func(_ *testing.T, blob []byte) []byte { return blob },
		ptrSize:   4,
		sizes:     []int64{4, 1, 4, 12, 8, 4, 32, 32},
		aligns:    []int{4, 1, 4, 4, 4, 4, 4, 4},
		dumps:     sampleDumps32,
		decl:      sampleDecl32,
		coreInsns: sampleCoreInsns32,
	},
}

// path writes f's file of sampleBTF and returns its path.
func (f sampleFile) path(t *testing.T) string {
	t.Helper()
	return writeTestFile(t, "sample-"+f.name, string(f.data(t, sampleBTF(t))))
}

// parse reads f's file of sampleBTF with BtfParse.
func (f sampleFile) parse(t *testing.T) *Btf {
	t.Helper()

	table, err := BtfParse(f.path(t))
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	t.Cleanup(func() { BtfFree(table) })
	return table
}

// sampleTypes are the kind and name of each type of sampleBTF from ID 1.
var sampleTypes = []struct {
	kind btf.Kind
	name string
}{
	{btf.KindInt, "int"},
	{btf.KindInt, "char"},
	{btf.KindPtr, ""},
	{btf.KindArray, ""},
	{btf.KindInt, "long long"},
	{btf.KindInt, "long"},
	{btf.KindStruct, "core_ptr_sample"},
	{btf.KindTypedef, "core_ptr_sample_t"},
}

// TestBtfParseELF32 parses sampleBTF from a 32-bit ELF file, a 64-bit one
// and a raw file: each gives the types as written, with the pointer size,
// sizes and alignments libbpf gives, 4-byte pointers for the 32-bit file
// and for the raw file, whose long is 4 bytes, and 8-byte pointers for the
// 64-bit file, so that its struct, with name at offset 4, is packed. The
// alignments follow the pointer size: long long is 4-aligned with 4-byte
// pointers.
func TestBtfParseELF32(t *testing.T) {
	for _, f := range sampleFiles {
		t.Run(f.name, func(t *testing.T) {
			spec := f.parse(t).spec
			if raw := spec.RawData(); !bytes.Equal(raw, sampleBTF(t)) {
				t.Errorf("BTF = %x, want sampleBTF", raw)
			}
			if got := spec.PointerSize(); got != f.ptrSize {
				t.Errorf("pointer size = %d, want %d", got, f.ptrSize)
			}
			for i, want := range sampleTypes {
				id := uint32(i + 1)
				typ, err := spec.TypeByID(id)
				if err != nil || typ.Kind != want.kind || typ.Name != want.name {
					t.Fatalf("type %d = %+v, %v; want %v %q", id, typ, err, want.kind, want.name)
				}
				if got := btfResolveSize(spec, id); got != f.sizes[i] {
					t.Errorf("type %d size = %d, want %d", id, got, f.sizes[i])
				}
				if got, err := spec.AlignOf(id); err != nil || got != f.aligns[i] {
					t.Errorf("type %d alignment = %d, %v; want %d", id, got, err, f.aligns[i])
				}
			}
		})
	}
}

// TestBtfPointerSizeSources checks the pointer size of kprobe.bpf.o's
// BTF, which has no long, from each source, as libbpf gives it: 8 for the
// object, whose open sets it, and for the object read with BtfParse, from
// its class, 4 for the same BTF in a 32-bit ELF file, and none for it raw.
func TestBtfPointerSizeSources(t *testing.T) {
	obj := openProgOpts(t, "kprobe.bpf.o", nil)
	if got := BpfObjectBTF(obj).spec.PointerSize(); got != 8 {
		t.Errorf("object BTF pointer size = %d, want 8", got)
	}

	path := progsDir + "/kprobe.bpf.o"
	blob := readELFSection(t, path, ".BTF")
	for _, c := range []struct {
		name string
		path string
		want int
	}{
		{"elf64", path, 8},
		{"elf32", writeTestFile(t, "kprobe32.o", string(elf32BTFFile(blob))), 4},
		{"raw", writeTestFile(t, "kprobe.btf", string(blob)), 0},
	} {
		table, err := BtfParse(c.path)
		if err != nil {
			t.Fatalf("%s: BtfParse: %v", c.name, err)
		}
		if got := table.spec.PointerSize(); got != c.want {
			t.Errorf("%s: pointer size = %d, want %d", c.name, got, c.want)
		}
		BtfFree(table)
	}
}

// TestBtfParseELF32Base parses a 32-bit ELF file whose .BTF is split BTF on
// the distilled base in its .BTF.base: the class sets the pointer size of
// the split table, 4 bytes, and not the base's, which has no long, as
// libbpf's btf_parse_elf sets it after btf_new of the split BTF; the same
// sections in a 64-bit file give 8.
func TestBtfParseELF32Base(t *testing.T) {
	base, split := btfBaseBlob(t), btfSplitBlob(t, 1)
	data := make([]byte, 8)
	elf32 := elf32File(elfSection{".data", data}, elfSection{".BTF", split}, elfSection{".BTF.base", base})
	for _, c := range []struct {
		name string
		path string
		want int
	}{
		{"elf32", writeTestFile(t, "base32.o", string(elf32)), 4},
		{"elf64", writeBTFObject(t, "base64.o", base, split), 8},
	} {
		table, err := BtfParse(c.path)
		if err != nil {
			t.Fatalf("%s: BtfParse: %v", c.name, err)
		}
		if got := BtfTypeCnt(table); got != 6 {
			t.Errorf("%s: %d types, want the base's and the split's 6", c.name, got)
		}
		if got := table.spec.PointerSize(); got != c.want {
			t.Errorf("%s: pointer size = %d, want %d", c.name, got, c.want)
		}
		BtfFree(table)
	}
}

// TestBtfDumpELF32 dumps a pointer, an array of pointers and the struct
// through its typedef from each file of sampleBTF, as data and as C
// declarations, with libbpf's text and return values: with 4-byte
// pointers the pointer reads 4 bytes and prints them in hex, and the
// struct is not packed; with 8-byte pointers 4 bytes are too short for a
// pointer, the 12-byte array holds one element and the struct is packed.
func TestBtfDumpELF32(t *testing.T) {
	for _, f := range sampleFiles {
		t.Run(f.name, func(t *testing.T) {
			var out strings.Builder
			dump, err := BtfDumpNew(f.parse(t), func(format string, args ...any) {
				fmt.Fprintf(&out, format, args...)
			}, nil)
			if err != nil {
				t.Fatalf("BtfDumpNew: %v", err)
			}
			defer BtfDumpFree(dump)

			for _, c := range f.dumps {
				out.Reset()
				ret, err := BtfDumpDumpTypeData(dump, c.id, sampleData(c.id)[:c.size], nil)
				if got := dumpDataRet(ret, err); got != c.ret || out.String() != c.text {
					t.Errorf("type %d in %d bytes = %d, %q; want %d, %q", c.id, c.size, got, out.String(), c.ret, c.text)
				}
			}
			out.Reset()
			if err := BtfDumpDumpType(dump, sampleTypedef); err != nil || out.String() != f.decl {
				t.Errorf("BtfDumpDumpType = %v, %q; want %q", err, out.String(), f.decl)
			}
		})
	}
}

// TestBtfCustomPathELF32 opens core_ptr.bpf.o with each file of sampleBTF
// as its custom BTF and checks handle_sample's CO-RE relocated
// instructions against libbpf's: the 32-bit ELF file and the raw file
// shrink the pointer loads to 32 bits and give the pointer size 4. It needs
// no privileges: the relocation runs before the load reaches the kernel.
func TestBtfCustomPathELF32(t *testing.T) {
	for _, f := range sampleFiles {
		t.Run(f.name, func(t *testing.T) {
			obj := openCustom(t, "core_ptr.bpf.o", f.path(t))
			insns, kernels := customRelocatedInsns(t, obj)
			if len(kernels) != 1 || kernels[0].PointerSize() != f.ptrSize {
				t.Fatalf("CO-RE targets %d BTFs, want only the custom one with %d-byte pointers", len(kernels), f.ptrSize)
			}
			got := hex.EncodeToString(insns[BpfObjectFindProgramByName(obj, "handle_sample")])
			if got != f.coreInsns {
				t.Errorf("handle_sample instructions\n got %s\nwant %s", got, f.coreInsns)
			}
		})
	}
}

// TestBtfGetTypeSizeELF32 checks the size of a pointer argument of a
// tracing multi target in each file of sampleBTF: libbpf's
// btf_get_type_size takes btf__pointer_size, 4 bytes for the 32-bit file
// and for the raw file, whose long is 4 bytes.
func TestBtfGetTypeSizeELF32(t *testing.T) {
	for _, f := range sampleFiles {
		t.Run(f.name, func(t *testing.T) {
			if got, typ := btfGetTypeSize(f.parse(t).spec, samplePtr); got != f.ptrSize || typ.Kind != btf.KindPtr {
				t.Errorf("pointer size = %d of %v, want %d of a pointer", got, typ.Kind, f.ptrSize)
			}
		})
	}
}

// TestTraceableFuncPointerSize checks that a function with a pointer
// argument is traceable in parsed BTF only when the BTF has a pointer size:
// without a long, btf__pointer_size is 0, so libbpf's btf_get_type_size
// gives the argument size 0 and btf_type_is_traceable_func refuses it, as
// it refuses a void argument.
func TestTraceableFuncPointerSize(t *testing.T) {
	for _, c := range []struct {
		name      string
		long      bool
		traceable bool
	}{
		{"no long", false, false},
		{"8-byte long", true, true},
	} {
		b := newTestBTF()
		intID := b.signedInt("int", 4)
		if c.long {
			b.signedInt("long", 8)
		}
		fn := b.fn("f", intID, b.ref("", btf.KindPtr, intID))
		spec, err := btf.Parse(b.spec(t).Raw(), binary.NativeEndian)
		if err != nil {
			t.Fatalf("%s: Parse: %v", c.name, err)
		}
		if got := btfTypeIsTraceableFunc(spec, spec.Type(fn)); got != c.traceable {
			t.Errorf("%s: traceable = %v, want %v", c.name, got, c.traceable)
		}
	}
}

// TestELF32ObjectRefused checks that the object open and the linker still
// refuse the 32-bit ELF file, as libbpf's bpf_object__elf_init and
// linker_load_obj_file do, whose class is all that keeps them from it:
// the linker with libbpf's EINVAL, the open with EINVAL where libbpf
// returns LIBBPF_ERRNO__FORMAT, as for every file the port's ELF reader
// refuses (DEVIATIONS 44).
func TestELF32ObjectRefused(t *testing.T) {
	path := writeTestFile(t, "sample32.o", string(elf32BTFFile(sampleBTF(t))))
	if obj, err := BpfObjectOpenFile(path, nil); !errors.Is(err, unix.EINVAL) {
		BpfObjectClose(obj)
		t.Errorf("BpfObjectOpenFile = %v, want EINVAL", err)
	}

	linker, err := BpfLinkerNew(filepath.Join(t.TempDir(), "linked.o"), nil)
	if err != nil {
		t.Fatalf("BpfLinkerNew: %v", err)
	}
	defer BpfLinkerFree(linker)
	if err := BpfLinkerAddFile(linker, path, nil); !errors.Is(err, unix.EINVAL) {
		t.Errorf("BpfLinkerAddFile = %v, want EINVAL", err)
	}
}
