// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	objelf "github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// btfBaseStrs is the string table of the distilled base of the .BTF.base
// tests: "int" at 1 and "u32" at 5. Its length, 9, is where the split
// .BTF's string offsets start.
const btfBaseStrs = "\x00int\x00u32\x00"

// btfBaseBlob returns a distilled base BTF with one type, the int that is
// type 1.
func btfBaseBlob(t *testing.T) []byte {
	t.Helper()

	spec, err := btf.NewSpec(binary.LittleEndian, []btf.Type{
		{Kind: btf.KindVoid},
		{NameOff: 1, Kind: btf.KindInt, SizeOrType: 4, Int: &btf.Int{Encoding: 32}},
	}, []byte(btfBaseStrs))
	if err != nil {
		t.Fatalf("base NewSpec: %v", err)
	}
	return spec.Raw()
}

// btfSplitBlob returns split BTF on btfBaseBlob: the typedef u32 of the
// base int, named with a base string, the typedef my_t of u32, named with
// its own string, a VAR v of my_t and the .data DATASEC of v, with size 0
// for the ELF section fixup. ref is the type the u32 typedef names, 1 for
// the base int.
func btfSplitBlob(t *testing.T, ref uint32) []byte {
	t.Helper()

	start := uint32(len(btfBaseStrs))
	spec, err := btf.NewSpec(binary.LittleEndian, []btf.Type{
		{Kind: btf.KindVoid},
		{NameOff: 5, Kind: btf.KindTypedef, SizeOrType: ref},
		{NameOff: start, Kind: btf.KindTypedef, SizeOrType: 2},
		{NameOff: start + 5, Kind: btf.KindVar, SizeOrType: 3, Var: &btf.Var{Linkage: btf.VarGlobalAllocated}},
		{NameOff: start + 7, Kind: btf.KindDatasec, DataSec: []btf.VarSecInfo{{Type: 4, Size: 4}}},
	}, []byte("my_t\x00v\x00.data\x00"))
	if err != nil {
		t.Fatalf("split NewSpec: %v", err)
	}
	return spec.Raw()
}

// writeBTFObject writes an ELF object with a .BTF section of split, a
// .BTF.base of base unless it is nil, and an 8-byte .data section, and
// returns its path.
func writeBTFObject(t *testing.T, name string, base, split []byte) string {
	t.Helper()

	sections := []objelf.OutputSection{
		{Name: ".data", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addralign: 8, Data: make([]byte, 8)},
		{Name: ".BTF", Type: elf.SHT_PROGBITS, Addralign: 4, Data: split},
	}
	if base != nil {
		sections = append(sections, objelf.OutputSection{Name: ".BTF.base", Type: elf.SHT_PROGBITS, Addralign: 4, Data: base})
	}
	sections = append(sections, objelf.OutputSection{Name: ".strtab", Type: elf.SHT_STRTAB, Addralign: 1})
	data, err := objelf.Marshal(&objelf.Output{Sections: sections})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// TestBtfParseELFBase parses an ELF object whose .BTF is split BTF on the
// distilled base in its .BTF.base, as libbpf's btf__parse_elf does: the
// table counts the base's types and the .BTF's, a .BTF type resolves a base
// type and a base string, the .BTF's DATASEC gets the ELF section's size,
// and the dump prints the split types through the base.
func TestBtfParseELFBase(t *testing.T) {
	b, err := BtfParse(writeBTFObject(t, "split.o", btfBaseBlob(t), btfSplitBlob(t, 1)))
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	if got := BtfTypeCnt(b); got != 6 {
		t.Fatalf("BtfTypeCnt = %d, want 6: void, the base int and four split types", got)
	}
	if got := b.spec.StartID(); got != 2 {
		t.Errorf("StartID = %d, want 2", got)
	}

	u32, err := b.spec.TypeByID(2)
	if err != nil || u32.Kind != btf.KindTypedef || u32.Name != "u32" || u32.SizeOrType != 1 {
		t.Fatalf("type 2 = %+v, %v; want the typedef u32 of type 1", u32, err)
	}
	if base, err := b.spec.TypeByID(u32.SizeOrType); err != nil || base.Kind != btf.KindInt || base.Name != "int" {
		t.Fatalf("base type 1 = %+v, %v; want the int", base, err)
	}
	if myT, err := b.spec.TypeByID(3); err != nil || myT.Name != "my_t" {
		t.Fatalf("type 3 = %+v, %v; want my_t", myT, err)
	}
	if data := b.spec.Find(".data", btf.KindDatasec); data == nil || data.SizeOrType != 8 {
		t.Errorf(".data DATASEC = %+v, want the ELF section size 8", data)
	}

	var out strings.Builder
	d, err := BtfDumpNew(b, func(format string, args ...any) { fmt.Fprintf(&out, format, args...) }, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}
	defer BtfDumpFree(d)
	if err := BtfDumpDumpType(d, 3); err != nil {
		t.Fatalf("BtfDumpDumpType: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "typedef int u32;") || !strings.Contains(got, "typedef u32 my_t;") {
		t.Errorf("dump = %q, want the two typedefs", got)
	}
}

// TestBtfParseELFBaseErrors fails BtfParse with EINVAL for a .BTF.base that
// does not parse, an empty one, and a split .BTF that refers past the base
// and its own types. Without a .BTF.base, the same .BTF is not split BTF:
// its string table does not start with the empty string.
func TestBtfParseELFBaseErrors(t *testing.T) {
	for _, c := range []struct {
		name        string
		base, split []byte
		log         string
	}{
		{"bad base", []byte{1, 2, 3, 4}, btfSplitBlob(t, 1), ".BTF.base: btf: header too short"},
		{"empty base", []byte{}, btfSplitBlob(t, 1), ".BTF.base: btf: header too short"},
		{"bad split", btfBaseBlob(t), btfSplitBlob(t, 99), "btf: type [2]: invalid referenced type ID 99"},
		{"no base", nil, btfSplitBlob(t, 1), "btf: malformed BTF string section"},
	} {
		_, err := BtfParse(writeBTFObject(t, "obj.o", c.base, c.split))
		var e *Error
		if !errors.As(err, &e) || e.Errno != unix.EINVAL || !strings.HasPrefix(e.Log, c.log) {
			t.Errorf("%s: BtfParse = %v, want EINVAL with %q", c.name, err, c.log)
		}
	}
}
