// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

package btf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/elf"
)

func TestParseKprobeBTF(t *testing.T) {
	o, err := elf.Open("../../testdata/progs/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("open object: %v", err)
	}
	spec, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if spec.Header.Magic != 0xeb9f {
		t.Fatalf("magic = 0x%x", spec.Header.Magic)
	}
	if spec.Header.Version != 1 {
		t.Fatalf("version = %d", spec.Header.Version)
	}
	if spec.NumTypes() < 22 {
		t.Fatalf("parsed %d types, want at least 22", spec.NumTypes())
	}
	if spec.Type(0).Kind != KindVoid {
		t.Fatalf("type 0 kind = %v, want void", spec.Type(0).Kind)
	}

	counts := spec.Find("counts", KindVar)
	if counts == nil {
		t.Fatal("counts VAR not found")
	}
	if counts.Var == nil || counts.Var.Linkage != 1 {
		t.Fatalf("counts linkage = %+v, want global allocated", counts.Var)
	}

	st, err := spec.TypeByID(counts.SizeOrType)
	if err != nil {
		t.Fatalf("counts type: %v", err)
	}
	if st.Kind != KindStruct || len(st.Members) != 4 {
		t.Fatalf("counts type = %v with %d members", st.Kind, len(st.Members))
	}

	typeMember := spec.Member(st, "type")
	if typeMember == nil {
		t.Fatal("type member not found")
	}
	typePtr, err := spec.TypeByID(typeMember.Type)
	if err != nil || typePtr.Kind != KindPtr {
		t.Fatalf("type member type = %v, %v", typePtr, err)
	}
	typeArray, err := spec.TypeByID(typePtr.SizeOrType)
	if err != nil || typeArray.Kind != KindArray {
		t.Fatalf("type member array = %v, %v", typeArray, err)
	}
	if typeArray.Array == nil || typeArray.Array.Nelems != 2 {
		t.Fatalf("map type nelems = %+v, want 2", typeArray.Array)
	}

	maxMember := spec.Member(st, "max_entries")
	if maxMember == nil {
		t.Fatal("max_entries member not found")
	}
	maxPtr, err := spec.TypeByID(maxMember.Type)
	if err != nil || maxPtr.Kind != KindPtr {
		t.Fatalf("max_entries type = %v, %v", maxPtr, err)
	}
	maxArray, err := spec.TypeByID(maxPtr.SizeOrType)
	if err != nil || maxArray.Kind != KindArray {
		t.Fatalf("max_entries array = %v, %v", maxArray, err)
	}
	if maxArray.Array == nil || maxArray.Array.Nelems != 1 {
		t.Fatalf("max_entries nelems = %+v, want 1", maxArray.Array)
	}

	keyMember := spec.Member(st, "key")
	if keyMember == nil {
		t.Fatal("key member not found")
	}
	keyPtr, err := spec.TypeByID(keyMember.Type)
	if err != nil || keyPtr.Kind != KindPtr {
		t.Fatalf("key type = %v, %v", keyPtr, err)
	}
	keyTypedef, err := spec.TypeByID(keyPtr.SizeOrType)
	if err != nil || keyTypedef.Kind != KindTypedef || keyTypedef.Name != "__u32" {
		t.Fatalf("key typedef = %+v, %v", keyTypedef, err)
	}
	keyInt, err := spec.TypeByID(keyTypedef.SizeOrType)
	if err != nil || keyInt.Kind != KindInt {
		t.Fatalf("key int = %+v, %v", keyInt, err)
	}

	valueMember := spec.Member(st, "value")
	if valueMember == nil {
		t.Fatal("value member not found")
	}
	valuePtr, err := spec.TypeByID(valueMember.Type)
	if err != nil || valuePtr.Kind != KindPtr {
		t.Fatalf("value type = %v, %v", valuePtr, err)
	}
	valueTypedef, err := spec.TypeByID(valuePtr.SizeOrType)
	if err != nil || valueTypedef.Kind != KindTypedef || valueTypedef.Name != "__u64" {
		t.Fatalf("value typedef = %+v, %v", valueTypedef, err)
	}

	handle := spec.Find("handle_open", KindFunc)
	if handle == nil {
		t.Fatal("handle_open FUNC not found")
	}
	proto, err := spec.TypeByID(handle.SizeOrType)
	if err != nil || proto.Kind != KindFuncProto {
		t.Fatalf("handle_open proto = %+v, %v", proto, err)
	}
	if len(proto.Params) != 1 || proto.Params[0].Name != "ctx" {
		t.Fatalf("handle_open params = %+v", proto.Params)
	}
	ctxType, err := spec.TypeByID(proto.Params[0].Type)
	if err != nil || ctxType.Kind != KindPtr {
		t.Fatalf("ctx type = %+v, %v", ctxType, err)
	}
	ctxTarget, err := spec.TypeByID(ctxType.SizeOrType)
	if err != nil || ctxTarget.Kind != KindVoid {
		t.Fatalf("ctx target = %+v, %v", ctxTarget, err)
	}

	maps := spec.Find(".maps", KindDatasec)
	if maps == nil {
		t.Fatal(".maps DATASEC not found")
	}
	if len(maps.DataSec) != 1 {
		t.Fatalf(".maps has %d variables", len(maps.DataSec))
	}
	if maps.DataSec[0].Type != counts.ID {
		t.Fatalf(".maps variable type = %d, want %d", maps.DataSec[0].Type, counts.ID)
	}
	if maps.DataSec[0].Size != 32 {
		t.Fatalf(".maps variable size = %d, want 32", maps.DataSec[0].Size)
	}

	if _, err := spec.TypeByID(uint32(spec.NumTypes())); err == nil {
		t.Fatal("TypeByID accepted an out-of-range id")
	}
}

func TestFixupDatasecSizes(t *testing.T) {
	o, err := elf.Open("../../testdata/progs/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("open object: %v", err)
	}
	spec, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	sizes := map[string]uint32{".maps": 32, "license": 4}
	if err := spec.FixupDatasecSizes(sizes); err != nil {
		t.Fatalf("FixupDatasecSizes: %v", err)
	}

	maps := spec.Find(".maps", KindDatasec)
	if maps == nil || maps.SizeOrType != 32 {
		t.Fatalf(".maps datasec = %+v, want size 32", maps)
	}
	license := spec.Find("license", KindDatasec)
	if license == nil || license.SizeOrType != 4 {
		t.Fatalf("license datasec = %+v, want size 4", license)
	}

	off := spec.typeStart + int(maps.rawOff) + 8
	if got := spec.ByteOrder.Uint32(spec.raw[off:]); got != 32 {
		t.Fatalf("patched .maps size = %d, want 32", got)
	}
	if got := spec.ByteOrder.Uint32(o.BTF[off:]); got != 0 {
		t.Fatalf("original .maps size = %d, want 0", got)
	}
	if len(spec.Raw()) != len(o.BTF) {
		t.Fatalf("Raw length = %d, want %d", len(spec.Raw()), len(o.BTF))
	}
}

func TestFixupDatasecOffsets(t *testing.T) {
	o, err := elf.Open("../../testdata/progs/ringbuf.bpf.o")
	if err != nil {
		t.Fatalf("open object: %v", err)
	}
	spec, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := spec.FixupDatasecSizes(map[string]uint32{".maps": 32, "license": 4}); err != nil {
		t.Fatalf("FixupDatasecSizes: %v", err)
	}
	if err := spec.FixupDatasecOffsets(map[string]uint32{"events": 0, "events2": 16, "LICENSE": 0, "target_comm": 0}); err != nil {
		t.Fatalf("FixupDatasecOffsets: %v", err)
	}

	maps := spec.Find(".maps", KindDatasec)
	if maps == nil || len(maps.DataSec) != 2 {
		t.Fatalf(".maps datasec = %+v, want two variables", maps)
	}
	for i, want := range []uint32{0, 16} {
		v, err := spec.TypeByID(maps.DataSec[i].Type)
		if err != nil {
			t.Fatalf("type %d: %v", maps.DataSec[i].Type, err)
		}
		if v.Kind != KindVar {
			t.Fatalf(".maps member %d kind = %v, want var", i, v.Kind)
		}
		if maps.DataSec[i].Offset != want {
			t.Errorf("%s offset = %d, want %d", v.Name, maps.DataSec[i].Offset, want)
		}
		off := spec.typeStart + int(maps.rawOff) + 12 + i*12 + 4
		if got := spec.ByteOrder.Uint32(spec.raw[off:]); got != want {
			t.Errorf("%s raw offset = %d, want %d", v.Name, got, want)
		}
	}
}

// TestFixupDatasecHiddenVars marks the .rodata globals of the global data
// object as hidden and checks that only they become static, in the parsed
// types and in a fresh parse of the raw blob.
func TestFixupDatasecHiddenVars(t *testing.T) {
	o, err := elf.Open("../../testdata/progs/global_data.bpf.o")
	if err != nil {
		t.Fatalf("open object: %v", err)
	}
	spec, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	hidden := map[string]bool{"rodata_pad": true, "rodata_value": true, "data_static": true}
	if err := spec.FixupDatasecHiddenVars(hidden); err != nil {
		t.Fatalf("FixupDatasecHiddenVars: %v", err)
	}
	again, err := Parse(spec.Raw(), spec.ByteOrder)
	if err != nil {
		t.Fatalf("Parse patched blob: %v", err)
	}

	want := map[string]uint32{
		"rodata_pad":   VarStatic,
		"rodata_value": VarStatic,
		"data_static":  VarStatic,
		"data_magic":   VarGlobalAllocated,
		"data_counter": VarGlobalAllocated,
		"bss_counter":  VarGlobalAllocated,
	}
	for name, linkage := range want {
		for _, s := range []*Spec{spec, again} {
			v := s.Find(name, KindVar)
			if v == nil || v.Var == nil {
				t.Fatalf("VAR %s not found", name)
			}
			if v.Var.Linkage != linkage {
				t.Errorf("%s linkage = %d, want %d", name, v.Var.Linkage, linkage)
			}
		}
	}

	ds := spec.Find(".data", KindDatasec)
	if err := spec.SetVarLinkage(ds.ID, VarStatic); err == nil {
		t.Fatal("SetVarLinkage accepted a DATASEC")
	}
}

// TestSetDatasec patches a DATASEC size and variable offset and reads them
// back from a fresh parse of the raw blob.
func TestSetDatasec(t *testing.T) {
	o, err := elf.Open("../../testdata/progs/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("open object: %v", err)
	}
	spec, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	maps := spec.Find(".maps", KindDatasec)
	if maps == nil || len(maps.DataSec) != 1 {
		t.Fatalf(".maps datasec = %+v, want one variable", maps)
	}

	if err := spec.SetDatasecSize(maps.ID, 48); err != nil {
		t.Fatalf("SetDatasecSize: %v", err)
	}
	if err := spec.SetDatasecVarOffset(maps.ID, 0, 16); err != nil {
		t.Fatalf("SetDatasecVarOffset: %v", err)
	}

	again, err := Parse(spec.Raw(), spec.ByteOrder)
	if err != nil {
		t.Fatalf("Parse patched blob: %v", err)
	}
	got := again.Find(".maps", KindDatasec)
	if got.SizeOrType != 48 || got.DataSec[0].Offset != 16 {
		t.Fatalf("patched .maps = size %d offset %d, want 48 and 16", got.SizeOrType, got.DataSec[0].Offset)
	}
	if maps.SizeOrType != 48 || maps.DataSec[0].Offset != 16 {
		t.Fatalf("parsed .maps = size %d offset %d, want 48 and 16", maps.SizeOrType, maps.DataSec[0].Offset)
	}

	if err := spec.SetDatasecSize(maps.DataSec[0].Type, 1); err == nil {
		t.Fatal("SetDatasecSize accepted a VAR")
	}
	if err := spec.SetDatasecSize(uint32(spec.NumTypes()), 1); err == nil {
		t.Fatal("SetDatasecSize accepted an out-of-range id")
	}
	if err := spec.SetDatasecVarOffset(maps.ID, 1, 0); err == nil {
		t.Fatal("SetDatasecVarOffset accepted a missing member")
	}
}

func TestSortDatasecVars(t *testing.T) {
	o, err := elf.Open("../../testdata/progs/ringbuf.bpf.o")
	if err != nil {
		t.Fatalf("open object: %v", err)
	}
	spec, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	maps := spec.Find(".maps", KindDatasec)
	if maps == nil || len(maps.DataSec) != 2 {
		t.Fatalf(".maps datasec = %+v, want two variables", maps)
	}
	if err := spec.SetDatasecVarOffset(maps.ID, 0, 16); err != nil {
		t.Fatalf("SetDatasecVarOffset: %v", err)
	}
	if err := spec.SetDatasecVarOffset(maps.ID, 1, 0); err != nil {
		t.Fatalf("SetDatasecVarOffset: %v", err)
	}
	if err := spec.SortDatasecVars(); err != nil {
		t.Fatalf("SortDatasecVars: %v", err)
	}
	for i, want := range []uint32{0, 16} {
		if maps.DataSec[i].Offset != want {
			t.Errorf("variable %d offset = %d, want %d", i, maps.DataSec[i].Offset, want)
		}
		off := spec.typeStart + int(maps.rawOff) + 12 + i*12 + 4
		if got := spec.ByteOrder.Uint32(spec.raw[off:]); got != want {
			t.Errorf("variable %d raw offset = %d, want %d", i, got, want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse(nil, binary.LittleEndian); err == nil {
		t.Fatal("Parse accepted an empty blob")
	}
	if _, err := Parse(make([]byte, 24), binary.LittleEndian); err == nil {
		t.Fatal("Parse accepted a zero header")
	}

	b := newSpecBuilder()
	b.add(intType("int", 4, 1))
	raw := bytes.Clone(b.spec(t).Raw())
	binary.LittleEndian.PutUint32(raw[8:], 4)
	if _, err := Parse(raw, binary.LittleEndian); err == nil {
		t.Fatal("Parse accepted an unaligned type section")
	}
}

// TestFixupSkipsExternDatasecs allocates the .kconfig variables of the kconfig
// object the way the extern layout does, then runs the ELF-based fixups with
// no symbols and no section sizes: the .kconfig DATASEC keeps its size,
// offsets and linkage, because no ELF symbol or section backs it.
func TestFixupSkipsExternDatasecs(t *testing.T) {
	o, err := elf.Open("../../testdata/progs/kconfig.bpf.o")
	if err != nil {
		t.Fatalf("open object: %v", err)
	}
	spec, err := Parse(o.BTF, o.ByteOrder)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	ds := spec.Find(KconfigSec, KindDatasec)
	if ds == nil {
		t.Fatal("no .kconfig DATASEC")
	}
	if err := spec.SetDatasecSize(ds.ID, 64); err != nil {
		t.Fatalf("SetDatasecSize: %v", err)
	}
	for j, vsi := range ds.DataSec {
		if err := spec.SetVarLinkage(vsi.Type, VarGlobalAllocated); err != nil {
			t.Fatalf("SetVarLinkage: %v", err)
		}
		if err := spec.SetDatasecVarOffset(ds.ID, j, uint32(16*j)); err != nil {
			t.Fatalf("SetDatasecVarOffset: %v", err)
		}
	}

	if err := spec.FixupDatasecSizes(map[string]uint32{KconfigSec: 8}); err != nil {
		t.Fatalf("FixupDatasecSizes: %v", err)
	}
	if err := spec.FixupDatasecOffsets(map[string]uint32{"values": 0, "LICENSE": 0}); err != nil {
		t.Fatalf("FixupDatasecOffsets: %v", err)
	}
	if err := spec.FixupDatasecHiddenVars(map[string]bool{"CONFIG_TEST": true}); err != nil {
		t.Fatalf("FixupDatasecHiddenVars: %v", err)
	}

	if ds.SizeOrType != 64 {
		t.Errorf(".kconfig size = %d, want 64", ds.SizeOrType)
	}
	for j, vsi := range ds.DataSec {
		v, err := spec.TypeByID(vsi.Type)
		if err != nil {
			t.Fatalf("type %d: %v", vsi.Type, err)
		}
		if vsi.Offset != uint32(16*j) || v.Var.Linkage != VarGlobalAllocated {
			t.Errorf("%s offset %d linkage %d, want %d and allocated", v.Name, vsi.Offset, v.Var.Linkage, 16*j)
		}
	}
}

// TestRawData checks that RawData returns the blob of every spec: the one
// NewSpec built, Parse's copy, which is also what Raw returns, a split
// spec's own blob, for which Raw returns nil, nothing for a MergeSplit spec,
// which holds no blob, and the blob Dedup rebuilt, a new slice that leaves
// the one returned before as it was.
func TestRawData(t *testing.T) {
	order := binary.LittleEndian
	intType := Type{NameOff: 1, Kind: KindInt, SizeOrType: 4, Int: &Int{Encoding: 32}}
	built, err := NewSpec(order, []Type{{Kind: KindVoid}, intType}, []byte("\x00int\x00"))
	if err != nil {
		t.Fatalf("NewSpec: %v", err)
	}
	blob := bytes.Clone(built.RawData())
	if !bytes.Equal(built.RawData(), built.Raw()) {
		t.Errorf("built RawData = %x, want Raw %x", built.RawData(), built.Raw())
	}

	base, err := Parse(blob, order)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := base.RawData(); !bytes.Equal(got, blob) || &got[0] != &base.Raw()[0] {
		t.Errorf("parsed RawData = %x, want %x, the slice Raw returns", got, blob)
	}

	splitBlob, err := NewSpec(order, []Type{{Kind: KindVoid}, {NameOff: 5, Kind: KindTypedef, SizeOrType: 1}}, []byte("u32\x00"))
	if err != nil {
		t.Fatalf("split NewSpec: %v", err)
	}
	split, err := ParseSplit(splitBlob.Raw(), order, base)
	if err != nil {
		t.Fatalf("ParseSplit: %v", err)
	}
	if split.Raw() != nil || !bytes.Equal(split.RawData(), splitBlob.Raw()) {
		t.Errorf("split Raw = %x, RawData = %x; want nil and %x", split.Raw(), split.RawData(), splitBlob.Raw())
	}
	merged, err := MergeSplit(base, split)
	if err != nil {
		t.Fatalf("MergeSplit: %v", err)
	}
	if got := merged.RawData(); got != nil {
		t.Errorf("merged RawData = %x, want nil", got)
	}

	dup, err := NewSpec(order, []Type{{Kind: KindVoid}, intType, intType}, []byte("\x00int\x00"))
	if err != nil {
		t.Fatalf("dup NewSpec: %v", err)
	}
	before := dup.RawData()
	saved := bytes.Clone(before)
	if _, err := dup.Dedup(nil); err != nil {
		t.Fatalf("Dedup: %v", err)
	}
	after := dup.RawData()
	if !bytes.Equal(after, blob) || dup.TypeCnt() != 2 {
		t.Errorf("deduplicated RawData = %x with %d types, want %x with 2", after, dup.TypeCnt(), blob)
	}
	if !bytes.Equal(before, saved) {
		t.Errorf("Dedup changed the blob returned before: %x, want %x", before, saved)
	}
}
