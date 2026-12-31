// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"debug/elf"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// The fixtures whose .maps definitions initialize slots: map_slots.bpf.o,
// the same with its program array's target MANUAL, and the object whose
// prog_sec case a test turns into a refusal by renaming a symbol.
const (
	mapSlotsObject        = "map_slots.bpf.o"
	mapSlotsManualObject  = "map_slots_manual.bpf.o"
	mapSlotsProgSecObject = "map_slots_err_prog_sec.bpf.o"
)

// mapSlotsJumpTableSlots is the max_entries of map_slots.bpf.o's
// jump_table, whose slots 0 and 2 hold slot_target.
const mapSlotsJumpTableSlots = 3

// mapSlotLookup is the lookup of one slot of a map-in-map or program array:
// its errno and whether it holds the map or program it should.
type mapSlotLookup struct {
	LookupErrno int32 `json:"lookup_errno"`
	IsTarget    bool  `json:"is_target"`
}

// mapSlotsLoad is the load of map_slots.bpf.o: the lookup of outer_array's
// slot 0, a write of element 0 of the map it holds and what inner_array
// then holds, and the lookups of jump_table's slots.
type mapSlotsLoad struct {
	Object          string          `json:"object"`
	LoadErrno       int32           `json:"load_errno"`
	OuterArray      []mapSlotLookup `json:"outer_array"`
	InnerWriteErrno int32           `json:"inner_write_errno"`
	InnerValue      uint32          `json:"inner_value"`
	JumpTable       []mapSlotLookup `json:"jump_table"`
}

// mapSlotsManual is the load of map_slots_manual.bpf.o before its MANUAL
// slot_target is loaded, and the load after a prepare and a load of
// slot_target, with jump_table's slots.
type mapSlotsManual struct {
	Object            string          `json:"object"`
	LoadErrno         int32           `json:"load_errno"`
	LoadWarning       string          `json:"load_warning"`
	PreparedLoadErrno int32           `json:"prepared_load_errno"`
	JumpTable         []mapSlotLookup `json:"jump_table"`
}

// mapSlotFailure is a load of map_slots.bpf.o that fails filling a slot,
// with libbpf's warning when it names no descriptor number.
type mapSlotFailure struct {
	LoadErrno   int32   `json:"load_errno"`
	LoadWarning *string `json:"load_warning"`
}

// mapSlotFailures are the loads of map_slots.bpf.o with slot_target not
// loaded, and with jump_table or inner_array not created.
type mapSlotFailures struct {
	DisabledTarget     mapSlotFailure `json:"disabled_target"`
	UncreatedJumpTable mapSlotFailure `json:"uncreated_jump_table"`
	UncreatedInner     mapSlotFailure `json:"uncreated_inner"`
}

// mapSlotsRelaxed is the open with RelaxedMaps of the object whose map
// definition has a member libbpf does not know.
type mapSlotsRelaxed struct {
	Object    string     `json:"object"`
	OpenErrno int32      `json:"open_errno"`
	Def       *mimMapDef `json:"def"`
}

// TestMapSlotsOpen checks what the open reads from map_slots.bpf.o's .maps
// relocations: slot 0 of outer_array is inner_array, and jump_table's slots
// are slot_target, nil and slot_target, the last one setting the size. The
// maps keep the .maps section index and their variable's DATASEC index and
// offset, and BpfObjectClose drops the slots.
func TestMapSlotsOpen(t *testing.T) {
	obj := openProg(t, mapSlotsObject)
	inner := BpfObjectFindMapByName(obj, "inner_array")
	outer := BpfObjectFindMapByName(obj, "outer_array")
	jumpTable := BpfObjectFindMapByName(obj, "jump_table")
	target := BpfObjectFindProgramByName(obj, "slot_target")

	if !slices.Equal(outer.initMapSlots, []*BpfMap{inner}) || outer.initProgSlots != nil {
		t.Errorf("outer_array slots %v, %v, want [inner_array] and none", outer.initMapSlots, outer.initProgSlots)
	}
	if !slices.Equal(jumpTable.initProgSlots, []*BpfProgram{target, nil, target}) || jumpTable.initMapSlots != nil {
		t.Errorf("jump_table slots %v, %v, want [slot_target nil slot_target] and none", jumpTable.initProgSlots, jumpTable.initMapSlots)
	}
	if inner.initMapSlots != nil || inner.initProgSlots != nil {
		t.Errorf("inner_array has slots %v, %v", inner.initMapSlots, inner.initProgSlots)
	}

	ds := obj.btf.Find(mapsSec, btf.KindDatasec)
	mapsShndx := sectionIndexByName(obj.elf, mapsSec)
	for i, m := range []*BpfMap{inner, outer, jumpTable} {
		vi := ds.DataSec[m.btfVarIdx]
		v, err := obj.btf.TypeByID(vi.Type)
		mustSucceed(t, "map variable", err)
		if m.btfVarIdx != i || v.Name != m.name || m.secIdx != mapsShndx || m.secOffset != vi.Offset {
			t.Errorf("%s: var %d (%s), section %d, offset %d, want var %d, section %d, offset %d",
				m.name, m.btfVarIdx, v.Name, m.secIdx, m.secOffset, i, mapsShndx, vi.Offset)
		}
	}

	BpfObjectClose(obj)
	if outer.initMapSlots != nil || jumpTable.initProgSlots != nil {
		t.Error("the close kept the slots")
	}
}

// TestMapSlotsRelaxedOracle opens the object whose map definition has a
// member libbpf does not know, and the one whose inner map definition has
// one: strictly, by default and with RelaxedMaps false, the open is ENOTSUP
// with libbpf's message, which TestMapInMapOpenErrors also replays; with
// RelaxedMaps the member is ignored, and the map's definition is libbpf's.
func TestMapSlotsRelaxedOracle(t *testing.T) {
	f := readMimFixture(t)
	strict := NewBpfObjectOpenOpts()
	relaxed := NewBpfObjectOpenOpts()
	relaxed.RelaxedMaps = true

	_, err := BpfObjectOpenFile(progsDir+"/"+f.Relaxed.Object, strict)
	checkArenaError(t, "strict open", err, "bpf_object__open", int32(unix.ENOTSUP), "map 'refused': unknown field 'unknown'.")

	got := mapSlotsRelaxed{Object: f.Relaxed.Object}
	obj, err := BpfObjectOpenFile(progsDir+"/"+f.Relaxed.Object, relaxed)
	got.OpenErrno = int32(errnoOf(err))
	if err == nil {
		def := mimMapDefOf(BpfObjectFindMapByName(obj, "refused"))
		got.Def = &def
		BpfObjectClose(obj)
	}
	compareOracle(t, "relaxed open", got, f.Relaxed)

	obj = openProgOpts(t, "map_slots_err_inner_unknown.bpf.o", relaxed)
	inner, err := BpfMapInnerMap(BpfObjectFindMapByName(obj, "refused"))
	if err != nil || inner == nil || BpfMapTypeOf(inner) != BPF_MAP_TYPE_ARRAY || BpfMapValueSize(inner) != 4 {
		t.Errorf("relaxed inner map %v, %v, want an array of 4-byte values", inner, err)
	}
}

// TestMapSlotsProgramOfOtherSection renames the decoy program of
// map_slots_err_prog_sec.bpf.o, in the tc section, to target, the program
// in the xdp section that the program array's slot names. The name then
// finds decoy's program first, in another section than the slot's symbol,
// so the open is LIBBPF_ERRNO__RELOC with libbpf's message. The object
// opens as built, with target in the slot.
func TestMapSlotsProgramOfOtherSection(t *testing.T) {
	obj := openProg(t, mapSlotsProgSecObject)
	target := BpfObjectFindProgramByName(obj, "target")
	if slots := BpfObjectFindMapByName(obj, "refused").initProgSlots; !slices.Equal(slots, []*BpfProgram{target}) {
		t.Fatalf("slots %v, want [target]", slots)
	}

	data, err := os.ReadFile(progsDir + "/" + mapSlotsProgSecObject)
	mustSucceed(t, "read", err)
	patched := renameSymbol(t, data, "decoy", "target")
	_, err = BpfObjectOpenMem(patched, nil)
	checkArenaError(t, "open", err, "bpf_object__open", int32(libbpfErrnoReloc), ".maps relo #0: 'target' isn't an entry-point program")
}

// renameSymbol returns a copy of the ELF object data whose symbol from has
// the name of the symbol to: its st_name is to's.
func renameSymbol(t *testing.T, data []byte, from, to string) []byte {
	t.Helper()

	f, err := elf.NewFile(bytes.NewReader(data))
	mustSucceed(t, "parse ELF", err)
	syms, err := f.Symbols()
	mustSucceed(t, "symbols", err)
	symtab := f.SectionByType(elf.SHT_SYMTAB)
	raw, err := symtab.Data()
	mustSucceed(t, "symbol table", err)

	// debug/elf leaves out the null symbol, so symbol i is entry i+1.
	entry := func(name string) uint64 {
		for i, sym := range syms {
			if sym.Name == name {
				return uint64(i+1) * uint64(symtab.Entsize)
			}
		}
		t.Fatalf("no symbol %s", name)
		return 0
	}
	nameOff := f.ByteOrder.Uint32(raw[entry(to):])
	patched := append([]byte(nil), data...)
	f.ByteOrder.PutUint32(patched[symtab.Offset+entry(from):], nameOff)
	return patched
}

// TestMapSlotsRelocRefused moves relocations of map_slots.bpf.o's .maps
// section to other offsets and checks the open's refusal, as libbpf's
// bpf_object__collect_map_relos makes it: no map there, a map that is
// neither a map-in-map nor a program array, an offset before values or
// between two slots, a program in a map-in-map's slot and a map in a
// program array's. libbpf prints no message for the four EINVAL refusals
// after it found the map.
func TestMapSlotsRelocRefused(t *testing.T) {
	data, err := os.ReadFile(progsDir + "/" + mapSlotsObject)
	mustSucceed(t, "read", err)
	obj := openProg(t, mapSlotsObject)
	start := func(name string) uint64 {
		return uint64(BpfObjectFindMapByName(obj, name).secOffset)
	}
	values := func(name string) uint64 {
		m := BpfObjectFindMapByName(obj, name)
		v, err := obj.btf.TypeByID(obj.btf.Find(mapsSec, btf.KindDatasec).DataSec[m.btfVarIdx].Type)
		mustSucceed(t, "map variable", err)
		def, _ := skipModsAndTypedefs(obj.btf, v.SizeOrType)
		return start(name) + uint64(def.Members[len(def.Members)-1].Offset/8)
	}

	// Relocation 0 puts inner_array in outer_array, 1 and 2 put
	// slot_target in jump_table.
	for _, tc := range []struct {
		name   string
		entry  int
		offset uint64
		errno  unix.Errno
		log    string
	}{
		{"past the maps", 0, 0x1000, unix.EINVAL, ".maps relo #0: cannot find map 'inner_array' at rel->r_offset 4096"},
		{"plain array", 0, start("inner_array"), unix.EINVAL, ""},
		{"before values", 0, start("outer_array"), unix.EINVAL, ""},
		{"between slots", 1, values("jump_table") + 4, unix.EINVAL, ""},
		{"program in a map of maps", 1, values("outer_array"), libbpfErrnoReloc, ".maps relo #1: 'slot_target' isn't a BTF-defined map"},
		{"map in a program array", 0, values("jump_table"), unix.ESRCH, ".maps relo #0: 'inner_array' isn't a valid program reference"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BpfObjectOpenMem(patchRelocOffset(t, data, ".rel.maps", tc.entry, tc.offset), nil)
			checkArenaError(t, "open", err, "bpf_object__open", int32(tc.errno), tc.log)
		})
	}
}

// progArray returns a program array map with the given map slots, for the
// tests that check which maps land in which creation round.
func progArray(slots []*BpfMap) *BpfMap {
	return &BpfMap{name: "progs", mapType: BPF_MAP_TYPE_PROG_ARRAY, initMapSlots: slots}
}

// TestMapHasStaticSlots checks which maps write their slots with maps as soon
// as they are created: one that names slot targets and is not a program array.
func TestMapHasStaticSlots(t *testing.T) {
	tests := []struct {
		name string
		m    *BpfMap
		want bool
	}{
		{"no slots", &BpfMap{name: "plain"}, false},
		{"map slots", &BpfMap{name: "outer", initMapSlots: []*BpfMap{nil}}, true},
		{"program array without map slots", progArray(nil), false},
		// The type check keeps a program array out of the second round even
		// if it named map slots, which no object does.
		{"program array with map slots", progArray([]*BpfMap{nil}), false},
	}
	for _, tt := range tests {
		if got := mapHasStaticSlots(tt.m); got != tt.want {
			t.Errorf("%s: mapHasStaticSlots = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestMapCreationRounds checks the two rounds createMaps creates the maps in:
// a map whose slots name other maps lands in the second round even when it
// comes first in .maps, so every slot target is created before any slot is
// written. The other maps, program arrays and map-in-maps without slot targets
// among them, land in the first. Each map appears once, and the maps keep
// their .maps order inside their round.
func TestMapCreationRounds(t *testing.T) {
	maps := []*BpfMap{
		{name: "outer", initMapSlots: []*BpfMap{nil}},
		{name: "plain"},
		{name: "progs", mapType: BPF_MAP_TYPE_PROG_ARRAY},
		{name: "idle_mim", mapType: BPF_MAP_TYPE_ARRAY_OF_MAPS},
		{name: "outer2", initMapSlots: []*BpfMap{nil, nil}},
	}

	rounds := mapCreationRounds(maps)

	got := [2][]string{}
	for r, round := range rounds {
		for _, m := range round {
			got[r] = append(got[r], m.name)
		}
	}

	want := [2][]string{{"plain", "progs", "idle_mim"}, {"outer", "outer2"}}
	for r := range rounds {
		if !slices.Equal(got[r], want[r]) {
			t.Errorf("round %d = %v, want %v", r, got[r], want[r])
		}
	}
}

// TestInitMapInMapSlotsNotCreated checks that a slot whose target is not
// created fails before the kernel sees it: such a target keeps the placeholder
// descriptor from open time, which the kernel would refuse with a less clear
// error. A reused target has a real descriptor and stays allowed even with its
// autocreate flag clear; its update then runs and fails on the placeholder
// this test hands it, for a reason other than the slot check.
func TestInitMapInMapSlotsNotCreated(t *testing.T) {
	off := &BpfMap{name: "outer", initMapSlots: []*BpfMap{{name: "inner_off"}}}

	err := initMapInMapSlots(off)
	var lerr *Error
	if !errors.As(err, &lerr) || lerr.Errno != unix.EINVAL {
		t.Fatalf("initMapInMapSlots = %v, want EINVAL", err)
	}

	wantLog := "map 'outer': slot [0] map 'inner_off' is not created"
	if lerr.Log != wantLog {
		t.Errorf("log = %q, want %q", lerr.Log, wantLog)
	}

	fd, err := createPlaceholderFD()
	mustSucceed(t, "placeholder descriptor", err)
	t.Cleanup(func() { unix.Close(fd) })

	reused := &BpfMap{name: "inner_reused", reused: true, fd: fd}
	reusedOuter := &BpfMap{name: "outer2", fd: fd, initMapSlots: []*BpfMap{reused}}
	err = initMapInMapSlots(reusedOuter)
	if err == nil {
		t.Fatal("the update of a reused target's slot succeeded on a placeholder descriptor")
	}

	if strings.Contains(err.Error(), "is not created") {
		t.Errorf("a reused target failed the not-created check: %v", err)
	}
}

// mapDefBTF builds BTF map definitions by hand, with members a C struct
// cannot have, such as two of the same name. btf.NewSpec keeps the types as
// given, so each member carries its name as well as its name offset.
type mapDefBTF struct {
	b     *testBTF
	u32   uint32
	u64   uint32
	names map[string]uint32
}

func newMapDefBTF() *mapDefBTF {
	d := &mapDefBTF{b: newTestBTF(), names: map[string]uint32{}}
	d.u32 = d.b.sized("unsigned int", btf.KindInt, 4)
	d.u64 = d.b.sized("unsigned long long", btf.KindInt, 8)
	return d
}

// name returns the offset of the string s, added once.
func (d *mapDefBTF) name(s string) uint32 {
	if s == "" {
		return 0
	}
	if off, ok := d.names[s]; ok {
		return off
	}
	off := uint32(len(d.b.strs))
	d.b.strs = append(append(d.b.strs, s...), 0)
	d.names[s] = off
	return off
}

// field returns a member named name that encodes n, as __uint(name, n)
// does: a pointer to an array of n ints.
func (d *mapDefBTF) field(name string, n uint32) btf.Member {
	arr := d.b.add("", btf.Type{Kind: btf.KindArray, Array: &btf.Array{Type: d.u32, IndexType: d.u32, Nelems: n}})
	return btf.Member{NameOff: d.name(name), Name: name, Type: d.b.ref("", btf.KindPtr, arr)}
}

// typed returns a member named name that points to typeID, as
// __type(name, T) does.
func (d *mapDefBTF) typed(name string, typeID uint32) btf.Member {
	return btf.Member{NameOff: d.name(name), Name: name, Type: d.b.ref("", btf.KindPtr, typeID)}
}

// def adds a struct of members, placed one pointer after the other, and
// returns its id.
func (d *mapDefBTF) def(members ...btf.Member) uint32 {
	for i := range members {
		members[i].Offset = uint32(i) * 64
	}
	return d.b.add("", btf.Type{Kind: btf.KindStruct, Vlen: uint32(len(members)), SizeOrType: uint32(8 * len(members)), Members: members})
}

// TestParseBtfMapDefMemberOrder reads hand-built map definitions strictly
// and relaxed: the members are read in their order, so a key_size or
// value_size repeated with another value, or a key or value type whose size
// differs from an earlier size member, or a size member that differs from
// an earlier type, is EINVAL with libbpf's "conflicting" message naming the
// earlier size first, and the first bad member wins. A member libbpf does
// not know, an anonymous one included, is ENOTSUP when strict and ignored
// when relaxed. A key or value that is not a pointer, or points to a type
// without a size, and a definition without a type, are EINVAL.
func TestParseBtfMapDefMemberOrder(t *testing.T) {
	d := newMapDefBTF()
	array := func() btf.Member { return d.field("type", uint32(BPF_MAP_TYPE_ARRAY)) }
	unknown := btf.Member{NameOff: d.name("bogus"), Name: "bogus", Type: d.u32}
	anonymous := btf.Member{Type: d.u32}

	type want struct {
		errno     unix.Errno
		log       string
		keySize   uint32
		valueSize uint32
	}
	cases := []struct {
		name    string
		id      uint32
		strict  want
		relaxed want
	}{
		{"repeated key_size", d.def(array(), d.field("key_size", 4), d.field("key_size", 8)),
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 4 != 8."},
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 4 != 8."}},
		{"repeated value_size", d.def(array(), d.field("value_size", 16), d.field("value_size", 4)),
			want{errno: unix.EINVAL, log: "map 'm': conflicting value size 16 != 4."},
			want{errno: unix.EINVAL, log: "map 'm': conflicting value size 16 != 4."}},
		{"same size twice", d.def(array(), d.field("key_size", 4), d.field("key_size", 4)),
			want{keySize: 4}, want{keySize: 4}},
		{"key after key_size", d.def(array(), d.field("key_size", 8), d.typed("key", d.u32)),
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 8 != 4."},
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 8 != 4."}},
		{"key_size after key", d.def(array(), d.typed("key", d.u32), d.field("key_size", 8)),
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 4 != 8."},
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 4 != 8."}},
		{"value after value_size", d.def(array(), d.field("value_size", 8), d.typed("value", d.u64)),
			want{valueSize: 8}, want{valueSize: 8}},
		{"unknown member", d.def(array(), unknown, d.typed("value", d.u64)),
			want{errno: unix.ENOTSUP, log: "map 'm': unknown field 'bogus'."},
			want{valueSize: 8}},
		{"anonymous member", d.def(anonymous, array()),
			want{errno: unix.ENOTSUP, log: "map 'm': unknown field ''."},
			want{}},
		{"unknown before a conflict", d.def(array(), unknown, d.field("key_size", 4), d.typed("key", d.u64)),
			want{errno: unix.ENOTSUP, log: "map 'm': unknown field 'bogus'."},
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 4 != 8."}},
		{"conflict before unknown", d.def(array(), d.field("key_size", 4), d.typed("key", d.u64), unknown),
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 4 != 8."},
			want{errno: unix.EINVAL, log: "map 'm': conflicting key size 4 != 8."}},
		{"key not a pointer", d.def(array(), btf.Member{NameOff: d.name("key"), Name: "key", Type: d.u32}),
			want{errno: unix.EINVAL, log: "map 'm': key spec is not PTR: int."},
			want{errno: unix.EINVAL, log: "map 'm': key spec is not PTR: int."}},
		{"value of void", d.def(array(), d.typed("value", 0)),
			want{errno: unix.EINVAL, log: "map 'm': can't determine value size for type [0]: -22."},
			want{errno: unix.EINVAL, log: "map 'm': can't determine value size for type [0]: -22."}},
		{"no type", d.def(d.field("max_entries", 1)),
			want{errno: unix.EINVAL, log: "map 'm': map type isn't specified."},
			want{errno: unix.EINVAL, log: "map 'm': map type isn't specified."}},
	}
	spec := d.b.spec(t)

	for _, tc := range cases {
		for _, mode := range []struct {
			strict bool
			want   want
		}{{true, tc.strict}, {false, tc.relaxed}} {
			st, err := spec.TypeByID(tc.id)
			mustSucceed(t, "definition", err)
			m := &BpfMap{name: "m"}
			err = fillMapDef(spec, st, m, mode.strict)

			var got want
			var e *Error
			if errors.As(err, &e) {
				got.errno, got.log = e.Errno, e.Log
			} else if err != nil {
				got.errno, got.log = unix.Errno(0), err.Error()
			} else {
				got.keySize, got.valueSize = m.keySize, m.valueSize
			}
			if got != mode.want {
				t.Errorf("%s, strict %v: got %+v, want %+v", tc.name, mode.strict, got, mode.want)
			}
		}
	}
}
