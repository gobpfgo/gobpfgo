// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// mapSlotsInnerValue is the value the map-in-map oracle scenario writes into
// element 0 of the map in slot 0 of outer_array.
const mapSlotsInnerValue = 0x4321

// skipWithoutMapSlots skips the test where map_slots.bpf.o cannot load:
// on a kernel without arrays of maps and program arrays, and when bpf() is
// not permitted.
func skipWithoutMapSlots(t *testing.T) {
	t.Helper()

	for _, mapType := range []BpfMapType{BPF_MAP_TYPE_ARRAY_OF_MAPS, BPF_MAP_TYPE_PROG_ARRAY} {
		ok, err := LibbpfProbeBpfMapType(mapType)
		skipIfNotPermitted(t, err)
		if err != nil {
			t.Fatalf("probe map type %d: %v", mapType, err)
		}
		if !ok {
			t.Skipf("kernel has no map type %d", mapType)
		}
	}
}

// mapFDID returns the kernel id of the loaded map m.
func mapFDID(t *testing.T, m *BpfMap) uint32 {
	t.Helper()

	info, err := sys.MapInfoByFD(BpfMapFD(m))
	mustSucceed(t, "info of "+BpfMapName(m), err)
	return info.ID
}

// progFDID returns the kernel id of the loaded program p, found through
// BpfProgramFD.
func progFDID(t *testing.T, p *BpfProgram) uint32 {
	t.Helper()

	info, err := sys.ProgInfoByFD(BpfProgramFD(p))
	mustSucceed(t, "info of "+BpfProgramName(p), err)
	return info.ID
}

// slotKey returns the 4-byte key of slot.
func slotKey(slot uint32) []byte {
	return binary.NativeEndian.AppendUint32(nil, slot)
}

// mapSlotLookups looks up the first n slots of the map-in-map or program
// array m, whose lookup from user space returns the kernel id of the map or
// program a slot holds, and records each errno and whether the slot holds
// id.
func mapSlotLookups(m *BpfMap, n, id uint32) []mapSlotLookup {
	var got []mapSlotLookup
	for slot := range n {
		value := make([]byte, 4)
		err := BpfMapLookupElem(m, slotKey(slot), value, 0)
		got = append(got, mapSlotLookup{
			LookupErrno: int32(errnoOf(err)),
			IsTarget:    err == nil && binary.NativeEndian.Uint32(value) == id,
		})
	}
	return got
}

// TestMapSlotsLoadOracle loads map_slots.bpf.o and compares it with libbpf:
// slot 0 of outer_array holds inner_array, whose element 0 then reads and
// writes, and jump_table's slots 0 and 2 hold slot_target, whose
// descriptor is BpfProgramFD's, while slot 1 is empty and its lookup is
// ENOENT. The port has no BPF_MAP_GET_FD_BY_ID, which the oracle opens the
// slot's map with, so element 0 is written through inner_array once the
// slot is known to hold its id. The load drops the slots it wrote.
func TestMapSlotsLoadOracle(t *testing.T) {
	skipWithoutMapSlots(t)
	f := readMimFixture(t)
	obj := openProg(t, mapSlotsObject)
	inner := BpfObjectFindMapByName(obj, "inner_array")
	outer := BpfObjectFindMapByName(obj, "outer_array")
	jumpTable := BpfObjectFindMapByName(obj, "jump_table")
	target := BpfObjectFindProgramByName(obj, "slot_target")
	loadOrSkip(t, obj)

	got := mapSlotsLoad{Object: mapSlotsObject}
	got.OuterArray = mapSlotLookups(outer, 1, mapFDID(t, inner))
	if got.OuterArray[0].IsTarget {
		err := BpfMapUpdateElem(inner, slotKey(0), binary.NativeEndian.AppendUint32(nil, mapSlotsInnerValue), 0)
		got.InnerWriteErrno = int32(errnoOf(err))
		value := make([]byte, 4)
		if err == nil && BpfMapLookupElem(inner, slotKey(0), value, 0) == nil {
			got.InnerValue = binary.NativeEndian.Uint32(value)
		}
	}
	got.JumpTable = mapSlotLookups(jumpTable, mapSlotsJumpTableSlots, progFDID(t, target))
	compareOracle(t, "slots", got, f.Slots)

	if outer.initMapSlots != nil || jumpTable.initProgSlots != nil {
		t.Errorf("the load kept the slots %v and %v", outer.initMapSlots, jumpTable.initProgSlots)
	}
}

// TestMapSlotsManualOracle loads map_slots_manual.bpf.o, whose jump_table
// names the MANUAL slot_target, and compares with libbpf: before the
// program is loaded, the object load fails with EINVAL and libbpf's "is
// MANUAL but not loaded" message; after a prepare and a BpfProgramLoad of
// slot_target, the object load fills slots 0 and 2 with it.
func TestMapSlotsManualOracle(t *testing.T) {
	skipWithoutMapSlots(t)
	f := readMimFixture(t)

	got := mapSlotsManual{Object: mapSlotsManualObject}
	obj := openProg(t, mapSlotsManualObject)
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	got.LoadErrno = int32(errnoOf(err))
	got.LoadWarning = errorLog(err)
	checkProgramError(t, err, "bpf_object__load", unix.EINVAL)

	obj = openProg(t, mapSlotsManualObject)
	target := BpfObjectFindProgramByName(obj, "slot_target")
	err = BpfObjectPrepare(obj)
	if err == nil {
		err = BpfProgramLoad(target)
	}
	if err == nil {
		err = BpfObjectLoad(obj)
	}
	got.PreparedLoadErrno = int32(errnoOf(err))
	if err == nil {
		got.JumpTable = mapSlotLookups(BpfObjectFindMapByName(obj, "jump_table"), mapSlotsJumpTableSlots, progFDID(t, target))
	}
	compareOracle(t, "manual", got, f.Manual)
}

// TestMapSlotFailuresOracle loads map_slots.bpf.o in ways that make a slot
// fail and compares with libbpf: with slot_target DISABLED, jump_table gets
// libbpf's -ENOENT for its descriptor and the kernel's EBADF fails the
// load, with libbpf's message; with jump_table or inner_array not created,
// the update goes to, or names, a placeholder memfd, and the kernel's
// EINVAL fails the load. Each failed load leaves no map descriptor.
func TestMapSlotFailuresOracle(t *testing.T) {
	skipWithoutMapSlots(t)
	f := readMimFixture(t)

	load := func(prog, m string, warning bool) mapSlotFailure {
		t.Helper()

		obj := openProg(t, mapSlotsObject)
		if prog != "" {
			mustSucceed(t, "autoload off", BpfProgramSetAutoload(BpfObjectFindProgramByName(obj, prog), false))
		}
		if m != "" {
			mustSucceed(t, "autocreate off", BpfMapSetAutocreate(BpfObjectFindMapByName(obj, m), false))
		}
		err := BpfObjectLoad(obj)
		skipIfNotPermitted(t, err)
		for _, om := range objectMaps(obj) {
			if fd := BpfMapFD(om); fd != -1 {
				t.Errorf("%s keeps descriptor %d after the failed load", BpfMapName(om), fd)
			}
		}
		got := mapSlotFailure{LoadErrno: int32(errnoOf(err))}
		if warning {
			w := errorLog(err)
			got.LoadWarning = &w
		}
		return got
	}
	got := mapSlotFailures{
		DisabledTarget:     load("slot_target", "", true),
		UncreatedJumpTable: load("", "jump_table", false),
		UncreatedInner:     load("", "inner_array", false),
	}
	compareOracle(t, "slot failures", got, f.SlotFailures)
}

// TestMapSlotsPinnedReuse loads map_slots.bpf.o with outer_array and
// jump_table pinned, empties their slots and loads the object again, which
// reuses both pinned maps. As in libbpf, the reused map-in-map is not
// written, so its slot 0 stays empty, while the program array's slots are
// written whether the map was created or reused, so slots 0 and 2 hold the
// second object's slot_target.
func TestMapSlotsPinnedReuse(t *testing.T) {
	skipWithoutMapSlots(t)
	dir := bpffsTempDir(t, "gobpfgo-slots-")
	t.Cleanup(func() { os.RemoveAll(dir) })

	open := func() (*BpfObject, *BpfMap, *BpfMap) {
		t.Helper()

		obj := openProg(t, mapSlotsObject)
		outer := BpfObjectFindMapByName(obj, "outer_array")
		jumpTable := BpfObjectFindMapByName(obj, "jump_table")
		for _, m := range []*BpfMap{outer, jumpTable} {
			path := filepath.Join(dir, BpfMapName(m))
			mustSucceed(t, "pin path of "+BpfMapName(m), BpfMapSetPinPath(m, &path))
		}
		loadOrSkip(t, obj)
		return obj, outer, jumpTable
	}

	first, outer, jumpTable := open()
	if !BpfMapIsPinned(outer) || !BpfMapIsPinned(jumpTable) {
		t.Fatal("the first load did not pin the maps")
	}
	mustSucceed(t, "empty outer_array", BpfMapDeleteElem(outer, slotKey(0), 0))
	for _, slot := range []uint32{0, 2} {
		mustSucceed(t, "empty jump_table", BpfMapDeleteElem(jumpTable, slotKey(slot), 0))
	}
	BpfObjectClose(first)

	second, outer, jumpTable := open()
	if !outer.reused || !jumpTable.reused {
		t.Fatal("the second load did not reuse the pinned maps")
	}
	want := mapSlotLookup{LookupErrno: int32(unix.ENOENT)}
	if got := mapSlotLookups(outer, 1, 0); got[0] != want {
		t.Errorf("reused outer_array slot 0 %+v, want empty", got[0])
	}
	target := BpfObjectFindProgramByName(second, "slot_target")
	got := mapSlotLookups(jumpTable, mapSlotsJumpTableSlots, progFDID(t, target))
	wantProgs := []mapSlotLookup{{IsTarget: true}, want, {IsTarget: true}}
	compareOracle(t, "reused jump_table", got, wantProgs)
}
