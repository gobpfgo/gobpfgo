// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/elf"
)

func TestBtfDump(t *testing.T) {
	table, err := BtfParse("../testdata/progs/dump.bpf.o")
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	defer BtfFree(table)

	wantBytes, err := os.ReadFile("../testdata/oracle/dump.txt")
	if err != nil {
		t.Fatalf("read dump fixture: %v", err)
	}
	if got, want := dumpAllTypes(t, table), string(wantBytes); got != want {
		reportFirstDiff(t, "dump", want, got)
	}
}

func TestBtfNewDump(t *testing.T) {
	obj, err := elf.Open("../testdata/progs/dump.bpf.o")
	if err != nil {
		t.Fatalf("elf.Open: %v", err)
	}
	table, err := BtfNew(obj.BTF)
	if err != nil {
		t.Fatalf("BtfNew: %v", err)
	}
	defer BtfFree(table)

	wantBytes, err := os.ReadFile("../testdata/oracle/dump.txt")
	if err != nil {
		t.Fatalf("read dump fixture: %v", err)
	}
	if got, want := dumpAllTypes(t, table), string(wantBytes); got != want {
		reportFirstDiff(t, "raw BTF dump", want, got)
	}
}

// TestBtfDumpDuplicateNames dumps two structs of one name and the types that
// use the second one, whose name gets a ___2 suffix the first time and is
// read back for every later use. The pinned libbpf's btf_dump printed the
// same text for the same types.
func TestBtfDumpDuplicateNames(t *testing.T) {
	strs, off := btfStrTab("int", "dup", "a", "b", "holder", "x", "y", "z", "dup_t")
	member := func(name string, typ, bitOff uint32) btf.Member {
		return btf.Member{NameOff: off[name], Type: typ, Offset: bitOff}
	}
	types := []btf.Type{
		{Kind: btf.KindVoid},
		{ID: 1, NameOff: off["int"], Kind: btf.KindInt, SizeOrType: 4, Int: &btf.Int{Encoding: 0x01000020}},
		{ID: 2, NameOff: off["dup"], Kind: btf.KindStruct, SizeOrType: 4, Members: []btf.Member{member("a", 1, 0)}},
		{ID: 3, NameOff: off["dup"], Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{member("a", 1, 0), member("b", 1, 32)}},
		{ID: 4, Kind: btf.KindPtr, SizeOrType: 2},
		{ID: 5, Kind: btf.KindPtr, SizeOrType: 3},
		{ID: 6, NameOff: off["holder"], Kind: btf.KindStruct, SizeOrType: 24, Members: []btf.Member{member("x", 4, 0), member("y", 5, 64), member("z", 3, 128)}},
		{ID: 7, NameOff: off["dup_t"], Kind: btf.KindTypedef, SizeOrType: 3},
	}
	table, err := BtfNew(newTestSpec(t, types, strs).Raw())
	if err != nil {
		t.Fatalf("BtfNew: %v", err)
	}
	defer BtfFree(table)

	want := "struct dup {\n\tint a;\n};\n\n" +
		"struct dup___2 {\n\tint a;\n\tint b;\n};\n\n" +
		"struct holder {\n\tstruct dup *x;\n\tstruct dup___2 *y;\n\tstruct dup___2 z;\n};\n\n" +
		"typedef struct dup___2 dup_t;\n\n"
	if got := dumpAllTypes(t, table); got != want {
		reportFirstDiff(t, "duplicate names", want, got)
	}
}

// TestBtfDumpPrototypeReturnEnum dumps anonymous enums that only a function
// prototype returns. A prototype does not count its return type as
// referenced, so each such enum is also a top-level definition, and the
// copy printed inline in the declarator gets ___2 enumerators; the enum a
// parameter uses is referenced and printed inline only. The text is what a
// scratch C program printed when it built these types with btf__add_* and
// called btf_dump__dump_type on every id, linked against the pinned libbpf.
func TestBtfDumpPrototypeReturnEnum(t *testing.T) {
	strs, off := btfStrTab("int", "RET_OK", "RET_ERR", "MODE_A", "MODE_B", "mode", "x", "handler_t", "BIG", "ops", "big")
	types := []btf.Type{
		{Kind: btf.KindVoid},
		{ID: 1, NameOff: off["int"], Kind: btf.KindInt, SizeOrType: 4, Int: &btf.Int{Encoding: 0x01000020}},
		{ID: 2, Kind: btf.KindEnum, SizeOrType: 4, Enums: []btf.Enum{{NameOff: off["RET_OK"]}, {NameOff: off["RET_ERR"], Value: 1}}},
		{ID: 3, Kind: btf.KindEnum, SizeOrType: 4, Enums: []btf.Enum{{NameOff: off["MODE_A"]}, {NameOff: off["MODE_B"], Value: 1}}},
		{ID: 4, Kind: btf.KindFuncProto, SizeOrType: 2, Params: []btf.Param{{NameOff: off["mode"], Type: 3}, {NameOff: off["x"], Type: 1}}},
		{ID: 5, Kind: btf.KindPtr, SizeOrType: 4},
		{ID: 6, NameOff: off["handler_t"], Kind: btf.KindTypedef, SizeOrType: 5},
		{ID: 7, Kind: btf.KindEnum64, SizeOrType: 8, Enum64s: []btf.Enum64{{NameOff: off["BIG"], Value: 1 << 32}}},
		{ID: 8, Kind: btf.KindFuncProto, SizeOrType: 7},
		{ID: 9, Kind: btf.KindPtr, SizeOrType: 8},
		{ID: 10, NameOff: off["ops"], Kind: btf.KindStruct, SizeOrType: 8, Members: []btf.Member{{NameOff: off["big"], Type: 9}}},
	}
	table, err := BtfNew(newTestSpec(t, types, strs).Raw())
	if err != nil {
		t.Fatalf("BtfNew: %v", err)
	}
	defer BtfFree(table)

	want := "enum {\n\tRET_OK = 0,\n\tRET_ERR = 1,\n};\n\n" +
		"typedef enum {\n\tRET_OK___2 = 0,\n\tRET_ERR___2 = 1,\n} (*handler_t)(enum {\n\tMODE_A = 0,\n\tMODE_B = 1,\n} mode, int x);\n\n" +
		"enum {\n\tBIG = 4294967296ULL,\n};\n\n" +
		"struct ops {\n\tenum {\n\t\tBIG___2 = 4294967296ULL,\n\t} (*big)(void);\n};\n\n"
	if got := dumpAllTypes(t, table); got != want {
		reportFirstDiff(t, "prototype return enum", want, got)
	}
}

func dumpAllTypes(t *testing.T, table *Btf) string {
	t.Helper()

	var out strings.Builder
	dump, err := BtfDumpNew(table, func(format string, args ...any) {
		fmt.Fprintf(&out, format, args...)
	}, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}
	defer BtfDumpFree(dump)

	for id := uint32(1); id < uint32(BtfTypeCnt(table)); id++ {
		if err := BtfDumpDumpType(dump, id); err != nil {
			t.Fatalf("BtfDumpDumpType(%d): %v", id, err)
		}
	}
	return out.String()
}

func TestBtfDumpEmitTypeDecl(t *testing.T) {
	checkBtfDumpDecl(t, "../testdata/progs/dump.bpf.o", "../testdata/oracle/dump-decl.txt", false)
}

func TestBtfDumpEmitTypeDeclStripMods(t *testing.T) {
	checkBtfDumpDecl(t, "../testdata/progs/dump.bpf.o", "../testdata/oracle/dump-decl-strip.txt", true)
}

// tagsBTF is raw BTF that the oracle builds with libbpf's API, because
// clang emits none of its tags: a plain type tag named arena, a kflagged
// type tag, kflagged decl tags on a struct, a member and a typedef, and
// decl tags on two plain type tags, with component_idx -1 on one and 0 on
// the other.
const tagsBTF = "../testdata/oracle/tags.btf"

// TestBtfDumpTags dumps every type of tagsBTF, and the declaration of
// each, and compares both with libbpf's.
func TestBtfDumpTags(t *testing.T) {
	table, err := BtfParse(tagsBTF)
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	defer BtfFree(table)

	wantBytes, err := os.ReadFile("../testdata/oracle/dump-tags.txt")
	if err != nil {
		t.Fatalf("read dump fixture: %v", err)
	}
	if got, want := dumpAllTypes(t, table), string(wantBytes); got != want {
		reportFirstDiff(t, "dump", want, got)
	}
	checkBtfDumpDecl(t, tagsBTF, "../testdata/oracle/dump-decl-tags.txt", false)
}

func checkBtfDumpDecl(t *testing.T, path, fixture string, stripMods bool) {
	t.Helper()

	table, err := BtfParse(path)
	if err != nil {
		t.Fatalf("BtfParse: %v", err)
	}
	defer BtfFree(table)

	var out strings.Builder
	dump, err := BtfDumpNew(table, func(format string, args ...any) {
		fmt.Fprintf(&out, format, args...)
	}, nil)
	if err != nil {
		t.Fatalf("BtfDumpNew: %v", err)
	}
	defer BtfDumpFree(dump)

	opts := &BtfDumpEmitTypeDeclOpts{FieldName: "field", StripMods: stripMods}
	for id := uint32(1); id < uint32(BtfTypeCnt(table)); id++ {
		switch table.spec.Type(id).Kind {
		case btf.KindVar, btf.KindDatasec, btf.KindFunc, btf.KindDeclTag:
			continue
		}
		if err := BtfDumpEmitTypeDecl(dump, id, opts); err != nil {
			t.Fatalf("BtfDumpEmitTypeDecl(%d): %v", id, err)
		}
		out.WriteString(";\n")
	}

	wantBytes, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatalf("read decl fixture: %v", err)
	}
	if got, want := out.String(), string(wantBytes); got != want {
		reportFirstDiff(t, "declaration", want, got)
	}
}

func reportFirstDiff(t *testing.T, what, want, got string) {
	t.Helper()

	wantLines := strings.Split(want, "\n")
	gotLines := strings.Split(got, "\n")
	for i := 0; i < len(wantLines) || i < len(gotLines); i++ {
		var wantLine, gotLine string
		if i < len(wantLines) {
			wantLine = wantLines[i]
		}
		if i < len(gotLines) {
			gotLine = gotLines[i]
		}
		if wantLine != gotLine {
			t.Fatalf("%s differs at line %d:\nwant: %q\ngot:  %q", what, i+1, wantLine, gotLine)
		}
	}
	t.Fatalf("%s differs", what)
}
