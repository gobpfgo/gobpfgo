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
