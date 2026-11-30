// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import (
	"encoding/binary"
	"os"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/elf"
)

// tableFixtures are objects whose BTF covers every kind the parser knows
// but the layout section.
var tableFixtures = []string{
	"../../testdata/progs/kprobe.bpf.o",
	"../../testdata/progs/dump.bpf.o",
	"../../testdata/progs/sanitize_enum64.bpf.o",
	"../../testdata/progs/subprog_arg_ctx.bpf.o",
}

// parseFixtureBTF parses the .BTF section of the object at path, and the
// same types encoded big-endian.
func parseFixtureBTF(t *testing.T, path string) map[string]*Spec {
	t.Helper()

	o, err := elf.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	little, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse %s: %v", path, err)
	}
	built, err := NewSpec(binary.BigEndian, little.AllTypes(), little.Strings)
	if err != nil {
		t.Fatalf("NewSpec big-endian: %v", err)
	}
	big, err := Parse(built.Raw(), binary.BigEndian)
	if err != nil {
		t.Fatalf("Parse big-endian: %v", err)
	}
	fresh, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse %s: %v", path, err)
	}
	return map[string]*Spec{"little-endian": fresh, "big-endian": big}
}

// TestRecordReadsMatchDecodedTypes checks that what TypeKind, TypeName and
// WalkRefs read from the records of a parsed spec is what the decoded types
// hold, in both byte orders, and that decoding the types one at a time in
// reverse gives the types AllTypes decodes in one block.
func TestRecordReadsMatchDecodedTypes(t *testing.T) {
	for _, path := range tableFixtures {
		for order, spec := range parseFixtureBTF(t, path) {
			t.Run(path+"/"+order, func(t *testing.T) {
				checkRecordReads(t, spec)

				one := parseAgain(t, spec)
				var reversed []Type
				for id := one.TypeCnt(); id > 0; id-- {
					reversed = append(reversed, *one.Type(id - 1))
				}
				slices.Reverse(reversed)
				block := parseAgain(t, spec).AllTypes()
				if !reflect.DeepEqual(reversed, block) {
					t.Error("types decoded one at a time differ from the ones decoded in one block")
				}
			})
		}
	}
}

// parseAgain parses the blob of spec into a new spec.
func parseAgain(t *testing.T, spec *Spec) *Spec {
	t.Helper()

	again, err := Parse(spec.Raw(), spec.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return again
}

// checkRecordReads compares the record reads of every type of spec, before
// any is decoded, with the decoded types.
func checkRecordReads(t *testing.T, spec *Spec) {
	t.Helper()

	type read struct {
		kind Kind
		name string
		refs []uint32
	}
	reads := make([]read, spec.TypeCnt())
	for id := range spec.TypeCnt() {
		reads[id] = read{kind: spec.TypeKind(id), name: spec.TypeName(id)}
	}
	err := spec.WalkRefs(1, func(id uint32, kind Kind, refs []uint32) error {
		if kind != reads[id].kind {
			t.Errorf("type %d: WalkRefs kind %v, TypeKind %v", id, kind, reads[id].kind)
		}
		reads[id].refs = slices.Clone(refs)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkRefs: %v", err)
	}

	for id := range spec.TypeCnt() {
		typ := spec.Type(id)
		var refs []uint32
		_ = typ.VisitTypeIDs(func(ref *uint32) error {
			refs = append(refs, *ref)
			return nil
		})
		if got := reads[id]; got.kind != typ.Kind || got.name != typ.Name || !slices.Equal(got.refs, refs) {
			t.Errorf("type %d: records read %v %q %v, decoded %v %q %v", id, got.kind, got.name, got.refs, typ.Kind, typ.Name, refs)
		}
		if again, _ := spec.TypeByID(id); again != typ {
			t.Errorf("type %d: TypeByID returned another *Type on the second call", id)
		}
	}
}

// splitWithData parses a module's split BTF with a VAR and a two-variable
// DATASEC of its own on top of a base with a VAR and a DATASEC, and returns
// the base, the split spec and a copy of the base blob.
func splitWithData(t *testing.T) (base, split *Spec, baseRaw []byte) {
	t.Helper()

	base = buildSpec(t, []Type{
		{Kind: KindVoid},
		{NameOff: 1, Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}},
		{NameOff: 5, Kind: KindVar, SizeOrType: 1, Var: &Var{Linkage: VarGlobalAllocated}},
		{NameOff: 14, Kind: KindDatasec, SizeOrType: 4, DataSec: []VarSecInfo{{Type: 2, Size: 4}}},
	}, "\x00int\x00base_var\x00.data\x00")

	strOff := uint32(len(base.Strings))
	module, err := NewSpec(binary.LittleEndian, []Type{
		{Kind: KindVoid},
		{NameOff: strOff + 1, Kind: KindVar, SizeOrType: 1, Var: &Var{Linkage: VarGlobalAllocated}},
		{NameOff: strOff + 9, Kind: KindDatasec, SizeOrType: 8, DataSec: []VarSecInfo{{Type: 4, Offset: 4, Size: 4}, {Type: 2, Size: 4}}},
	}, []byte("\x00mod_var\x00.bss\x00"))
	if err != nil {
		t.Fatalf("module NewSpec: %v", err)
	}
	split, err = ParseSplit(module.Raw(), binary.LittleEndian, base)
	if err != nil {
		t.Fatalf("ParseSplit: %v", err)
	}
	return base, split, slices.Clone(base.Raw())
}

// TestSplitRecordReads checks the kind, name and reference reads of a
// split spec, which find a base type's record in the base, against the
// decoded types.
func TestSplitRecordReads(t *testing.T) {
	_, split, _ := splitWithData(t)
	if split.TypeName(2) != "base_var" || split.TypeName(4) != "mod_var" || split.TypeKind(5) != KindDatasec {
		t.Fatalf("split reads base_var %q, mod_var %q and a %v", split.TypeName(2), split.TypeName(4), split.TypeKind(5))
	}
	checkRecordReads(t, split)
}

// TestSplitSetters checks that the setters refuse to change a split spec,
// its own types and its base's alike, and leave the base as it was: the
// spec keeps its blob only to decode its types. SetDatasecSize, and so
// FixupDatasecSizes, which BtfParse runs on the split .BTF of an object
// with a .BTF.base, change an own DATASEC's size in the split spec's blob
// and type, and still refuse a base DATASEC.
func TestSplitSetters(t *testing.T) {
	base, split, baseRaw := splitWithData(t)
	baseSec := *base.Type(3)

	for name, set := range map[string]func() error{
		"base VAR linkage":      func() error { return split.SetVarLinkage(2, VarStatic) },
		"own VAR linkage":       func() error { return split.SetVarLinkage(4, VarStatic) },
		"base DATASEC size":     func() error { return split.SetDatasecSize(3, 99) },
		"own DATASEC offset":    func() error { return split.SetDatasecVarOffset(5, 0, 8) },
		"DATASEC order":         split.SortDatasecVars,
		"DATASEC offset fixups": func() error { return split.FixupDatasecOffsets(map[string]uint32{"mod_var": 8}) },
	} {
		if err := set(); err == nil {
			t.Errorf("%s: changed split BTF", name)
		}
	}

	if !slices.Equal(base.Raw(), baseRaw) {
		t.Error("the base blob changed")
	}
	if got := base.Type(3); got.SizeOrType != baseSec.SizeOrType || base.Type(2).Var.Linkage != VarGlobalAllocated {
		t.Errorf("base types changed: DATASEC size %d, VAR linkage %d", got.SizeOrType, base.Type(2).Var.Linkage)
	}
	if sec := split.Type(5); sec.SizeOrType != 8 || sec.DataSec[0].Offset != 4 {
		t.Errorf("own DATASEC = size %d, first offset %d, want 8 and 4 unchanged", sec.SizeOrType, sec.DataSec[0].Offset)
	}

	sec := split.Type(5)
	sizeWord := func() uint32 {
		return split.ByteOrder.Uint32(split.raw[split.typeStart+int(sec.rawOff)+8:])
	}
	mustSucceed(t, "SetDatasecSize of an own DATASEC", split.SetDatasecSize(5, 99))
	if sec.SizeOrType != 99 || sizeWord() != 99 {
		t.Errorf("own DATASEC size = %d, %d in the split blob, want 99", sec.SizeOrType, sizeWord())
	}
	mustSucceed(t, "FixupDatasecSizes", split.FixupDatasecSizes(map[string]uint32{".bss": 16, ".data": 32}))
	if sec.SizeOrType != 16 || sizeWord() != 16 {
		t.Errorf("own DATASEC size after the fixup = %d, %d in the split blob, want 16", sec.SizeOrType, sizeWord())
	}
	if !slices.Equal(base.Raw(), baseRaw) || base.Type(3).SizeOrType != baseSec.SizeOrType {
		t.Error("the size fixup of the split spec changed the base")
	}
}

// TestDecodedTypeChangesAreSeen checks that a change made through the *Type
// a lookup returned is what later lookups, kind and name reads and Find see.
func TestDecodedTypeChangesAreSeen(t *testing.T) {
	spec := parseFixtureBTF(t, tableFixtures[0])["little-endian"]
	counts := spec.Find("counts", KindVar)
	if counts == nil {
		t.Fatal("counts VAR not found")
	}
	counts.Name = "renamed"
	counts.Kind = KindFunc

	if got := spec.TypeName(counts.ID); got != "renamed" {
		t.Errorf("TypeName = %q, want renamed", got)
	}
	if got := spec.TypeKind(counts.ID); got != KindFunc {
		t.Errorf("TypeKind = %v, want func", got)
	}
	if spec.Find("counts", KindVar) != nil || spec.Find("renamed", KindFunc) != counts {
		t.Error("Find does not see the changed name and kind")
	}
}

// TestConcurrentDecode reads one spec from several goroutines, as the
// objects of a process share the parsed vmlinux BTF, and requires every one
// to get the same *Type for an ID. Run it with -race.
func TestConcurrentDecode(t *testing.T) {
	spec := concurrentSpec(t)
	const readers = 8

	seen := make([][]*Type, readers)
	var wg sync.WaitGroup
	for r := range readers {
		wg.Go(func() {
			types := make([]*Type, spec.TypeCnt())
			for i := range types {
				// Readers start at different IDs, so they race on
				// the same types from different directions.
				id := (uint32(i) + uint32(r)*spec.TypeCnt()/readers) % spec.TypeCnt()
				spec.TypeName(id)
				types[id] = spec.Type(id)
			}
			spec.Find("task_struct", KindStruct)
			seen[r] = types
		})
	}
	wg.Wait()

	for r := 1; r < readers; r++ {
		if !slices.Equal(seen[r], seen[0]) {
			t.Fatalf("reader %d got other *Type values than reader 0", r)
		}
	}
}

// concurrentSpec returns the kernel BTF when it can be read, which has
// enough types for the readers to overlap, and the dump fixture otherwise.
func concurrentSpec(t *testing.T) *Spec {
	t.Helper()

	if data, err := os.ReadFile("/sys/kernel/btf/vmlinux"); err == nil {
		spec, err := Parse(data, binary.NativeEndian)
		if err != nil {
			t.Fatalf("Parse vmlinux: %v", err)
		}
		return spec
	}
	return parseFixtureBTF(t, tableFixtures[1])["little-endian"]
}

// TestParseRefusesOtherByteOrders checks that Parse refuses a byte order
// that is neither little- nor big-endian, whose records it cannot read.
func TestParseRefusesOtherByteOrders(t *testing.T) {
	o, err := elf.Open(tableFixtures[0])
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := Parse(o.BTF, middleEndian{o.ByteOrder}); err == nil {
		t.Fatal("Parse accepted a middle-endian byte order")
	}
}

// middleEndian reads the BTF magic as order does and swaps the halves of
// every 32-bit word.
type middleEndian struct{ binary.ByteOrder }

func (m middleEndian) Uint32(b []byte) uint32 {
	v := m.ByteOrder.Uint32(b)
	return v<<16 | v>>16
}
