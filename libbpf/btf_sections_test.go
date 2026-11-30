// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// withSectionType returns a copy of the 64-bit ELF image data whose first
// section named name has the section header type typ, and the section's
// index. Nothing else changes, so the section keeps its offset and size.
func withSectionType(t *testing.T, data []byte, name string, typ elf.SectionType) ([]byte, int) {
	t.Helper()

	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("parse ELF: %v", err)
	}
	idx := -1
	for i, s := range f.Sections {
		if s.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatalf("no %s section", name)
	}
	// e_shoff and e_shentsize of the ELF64 header, and sh_type at offset 4
	// of a section header.
	shoff := f.ByteOrder.Uint64(data[0x28:])
	shentsize := uint64(f.ByteOrder.Uint16(data[0x3a:]))
	out := bytes.Clone(data)
	f.ByteOrder.PutUint32(out[shoff+uint64(idx)*shentsize+4:], uint32(typ))
	return out, idx
}

// writeTemp writes data to name in a new temporary directory and returns
// its path.
func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// checkFormatError requires err to be the LIBBPF_ERRNO__FORMAT refusal of
// op for path, with libbpf's message about the section idx, name, of type
// typ.
func checkFormatError(t *testing.T, err error, op, path string, typ elf.SectionType, idx int, name string) {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Op != op || e.Errno != libbpfErrnoFormat || e.Path != path {
		t.Fatalf("error = %#v, want %s and LIBBPF_ERRNO__FORMAT for %s", err, op, path)
	}
	if want := fmt.Sprintf("unexpected section type (%d) of section(%d, %s)", uint32(typ), idx, name); e.Log != want {
		t.Errorf("log = %q, want %q", e.Log, want)
	}
}

// TestBtfParseSectionType checks that BtfParse refuses an ELF object whose
// .BTF, .BTF.ext or .BTF.base section is not SHT_PROGBITS with
// LIBBPF_ERRNO__FORMAT, as libbpf's btf_find_elf_sections does, before it
// looks for the .BTF, so a .BTF of SHT_NOBITS, which has no bytes, is not
// ENODATA. The copies of kprobe.bpf.o and of an object with a .BTF.base
// differ from the originals only in the section header type, and the
// originals parse.
func TestBtfParseSectionType(t *testing.T) {
	kprobe, err := os.ReadFile(progsDir + "/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("read kprobe.bpf.o: %v", err)
	}
	basePath := writeBTFObject(t, "split.o", btfBaseBlob(t), btfSplitBlob(t, 1))
	split, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read %s: %v", basePath, err)
	}

	for _, orig := range []string{progsDir + "/kprobe.bpf.o", basePath} {
		if _, err := BtfParse(orig); err != nil {
			t.Fatalf("BtfParse(%s): %v", orig, err)
		}
	}

	for _, c := range []struct {
		data    []byte
		section string
		typ     elf.SectionType
	}{
		{kprobe, ".BTF", elf.SHT_NOBITS},
		{kprobe, ".BTF", elf.SHT_NULL},
		{kprobe, ".BTF.ext", elf.SHT_NOBITS},
		{kprobe, ".BTF.ext", elf.SHT_NOTE},
		{split, ".BTF.base", elf.SHT_NOBITS},
		{split, ".BTF.base", elf.SHT_NULL},
	} {
		t.Run(fmt.Sprintf("%s/%v", c.section, c.typ), func(t *testing.T) {
			data, idx := withSectionType(t, c.data, c.section, c.typ)
			path := writeTemp(t, "patched.o", data)
			b, err := BtfParse(path)
			if b != nil {
				t.Errorf("BtfParse returned a table")
			}
			checkFormatError(t, err, "btf__parse", path, c.typ, idx, c.section)
		})
	}
}

// TestOpenBTFSectionType checks that the object open refuses a .BTF or
// .BTF.ext section that is not SHT_PROGBITS with LIBBPF_ERRNO__FORMAT, as
// libbpf's bpf_object__elf_collect does, also for a .BTF of SHT_NULL whose
// bytes are still there, and that the unpatched object opens.
func TestOpenBTFSectionType(t *testing.T) {
	kprobe, err := os.ReadFile(progsDir + "/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("read kprobe.bpf.o: %v", err)
	}
	openProg(t, "kprobe.bpf.o")

	for _, c := range []struct {
		section string
		typ     elf.SectionType
	}{
		{".BTF", elf.SHT_NULL},
		{".BTF", elf.SHT_NOBITS},
		{".BTF.ext", elf.SHT_NOBITS},
	} {
		t.Run(fmt.Sprintf("%s/%v", c.section, c.typ), func(t *testing.T) {
			data, idx := withSectionType(t, kprobe, c.section, c.typ)
			path := writeTemp(t, "kprobe.bpf.o", data)
			obj, err := BpfObjectOpenFile(path, nil)
			if obj != nil {
				BpfObjectClose(obj)
				t.Fatalf("open succeeded")
			}
			checkFormatError(t, err, "bpf_object__open", path, c.typ, idx, c.section)
		})
	}
}
