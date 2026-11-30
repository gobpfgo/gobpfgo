// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// mapInMapObject is the fixture whose maps of maps take their inner map
// templates from their definitions.
const mapInMapObject = "map_in_map.bpf.o"

// mimFixture is map-in-map.json, which the map-in-map oracle scenario
// writes: the open and load of map_in_map.bpf.o, an inner map set with
// bpf_map__set_inner_map_fd, a map of maps left out of the load, a load
// that fails creating an inner map, the slots map_slots.bpf.o initializes,
// the MANUAL program map_slots_manual.bpf.o's program array names, the
// loads that fail filling a slot, an unknown member that relaxed_maps
// opens, and the refused definitions and slot initializers.
type mimFixture struct {
	Object       string          `json:"object"`
	Open         mimOpen         `json:"open"`
	Load         mimLoad         `json:"load"`
	SetInner     mimSetInner     `json:"set_inner"`
	Unused       mimUnused       `json:"unused"`
	Failed       mimFailed       `json:"failed"`
	Slots        mapSlotsLoad    `json:"slots"`
	Manual       mapSlotsManual  `json:"manual"`
	SlotFailures mapSlotFailures `json:"slot_failures"`
	Relaxed      mapSlotsRelaxed `json:"relaxed"`
	Errors       []mimError      `json:"errors"`
}

// mimInnerState is what BpfMapInnerMap returns for a map: the errno of a
// refusal and whether there is an inner map.
type mimInnerState struct {
	InnerErrno int32 `json:"inner_errno"`
	HasInner   bool  `json:"has_inner"`
}

// mimMapDef is a map's definition after the open.
type mimMapDef struct {
	Name           string `json:"name"`
	Type           uint32 `json:"type"`
	KeySize        uint32 `json:"key_size"`
	ValueSize      uint32 `json:"value_size"`
	MaxEntries     uint32 `json:"max_entries"`
	MapFlags       uint32 `json:"map_flags"`
	BtfKeyTypeID   uint32 `json:"btf_key_type_id"`
	BtfValueTypeID uint32 `json:"btf_value_type_id"`
	Autocreate     bool   `json:"autocreate"`
}

// mimOpenMap is a map after the open, with its inner map's definition.
type mimOpenMap struct {
	Def mimMapDef `json:"def"`
	mimInnerState
	Inner *mimMapDef `json:"inner"`
}

// mimOpen is the open of map_in_map.bpf.o: the placeholders it made, its
// maps and the errno of BpfMapSetInnerMapFD on a map that holds no maps.
type mimOpen struct {
	Placeholders  int          `json:"placeholders"`
	Maps          []mimOpenMap `json:"maps"`
	SetInnerErrno int32        `json:"set_inner_errno"`
}

// mimKernelMap is a loaded map as the kernel reports it.
type mimKernelMap struct {
	Name           string `json:"name"`
	KernelName     string `json:"kernel_name"`
	Type           uint32 `json:"type"`
	KeySize        uint32 `json:"key_size"`
	ValueSize      uint32 `json:"value_size"`
	MaxEntries     uint32 `json:"max_entries"`
	MapFlags       uint32 `json:"map_flags"`
	BtfKeyTypeID   uint32 `json:"btf_key_type_id"`
	BtfValueTypeID uint32 `json:"btf_value_type_id"`
	mimInnerState
}

// mimInsert is the update of an outer map's slot 0 with a new inner map,
// and whether a lookup of the slot then returns the inner map's id.
type mimInsert struct {
	UpdateErrno   int32 `json:"update_errno"`
	LookupIsInner *bool `json:"lookup_is_inner"`
}

// mimLoad is the load of map_in_map.bpf.o and a run of read_inner after
// template arrays went into both outer maps.
type mimLoad struct {
	LoadErrno     int32          `json:"load_errno"`
	Placeholders  int            `json:"placeholders"`
	Maps          []mimKernelMap `json:"maps"`
	SetInnerErrno int32          `json:"set_inner_errno"`
	Array         mimInsert      `json:"array"`
	Hash          mimInsert      `json:"hash"`
	Mismatch      mimInsert      `json:"mismatch"`
	Result        [2]uint32      `json:"result"`
}

// mimSetInner is the load of map_in_map.bpf.o after BpfMapSetInnerMapFD
// gave outer_array an array of 8-byte values as its inner map template.
type mimSetInner struct {
	PlaceholdersBefore int   `json:"placeholders_before"`
	SetErrno           int32 `json:"set_errno"`
	PlaceholdersAfter  int   `json:"placeholders_after"`
	mimInnerState
	SecondSetErrno int32          `json:"second_set_errno"`
	LoadErrno      int32          `json:"load_errno"`
	Maps           []mimKernelMap `json:"maps"`
	Template       mimInsert      `json:"template"`
	SetShape       mimInsert      `json:"set_shape"`
	Hash           mimInsert      `json:"hash"`
	Result         [2]uint32      `json:"result"`
}

// mimUnused is the load of map_in_map.bpf.o without outer_unused.
type mimUnused struct {
	LoadErrno    int32 `json:"load_errno"`
	Placeholders int   `json:"placeholders"`
	mimInnerState
	SetInnerErrno        int32 `json:"set_inner_errno"`
	PlaceholdersAfterSet int   `json:"placeholders_after_set"`
}

// mimFailed is the load of map_in_map_bad_inner.bpf.o, which fails
// creating the inner map.
type mimFailed struct {
	Object           string `json:"object"`
	OpenPlaceholders int    `json:"open_placeholders"`
	LoadErrno        int32  `json:"load_errno"`
	LoadWarning      string `json:"load_warning"`
	Placeholders     int    `json:"placeholders"`
	mimInnerState
	SetInnerErrno        int32 `json:"set_inner_errno"`
	PlaceholdersAfterSet int   `json:"placeholders_after_set"`
}

// mimError is an object whose open libbpf refuses, with libbpf's errno and
// first warning.
type mimError struct {
	Object      string `json:"object"`
	OpenErrno   int32  `json:"open_errno"`
	OpenWarning string `json:"open_warning"`
}

func readMimFixture(t *testing.T) mimFixture {
	t.Helper()

	var f mimFixture
	readOracleJSON(t, "map-in-map.json", &f)
	if f.Object != mapInMapObject || len(f.Open.Maps) == 0 || len(f.Errors) == 0 {
		t.Fatalf("fixture has object %q, %d maps and %d errors", f.Object, len(f.Open.Maps), len(f.Errors))
	}
	return f
}

// mimMapDefOf records the definition of m.
func mimMapDefOf(m *BpfMap) mimMapDef {
	return mimMapDef{
		Name:           BpfMapName(m),
		Type:           uint32(BpfMapTypeOf(m)),
		KeySize:        BpfMapKeySize(m),
		ValueSize:      BpfMapValueSize(m),
		MaxEntries:     BpfMapMaxEntries(m),
		MapFlags:       BpfMapMapFlags(m),
		BtfKeyTypeID:   BpfMapBtfKeyTypeID(m),
		BtfValueTypeID: BpfMapBtfValueTypeID(m),
		Autocreate:     BpfMapAutocreate(m),
	}
}

// mimInnerStateOf records what BpfMapInnerMap returns for m, and returns
// the inner map.
func mimInnerStateOf(m *BpfMap) (mimInnerState, *BpfMap) {
	inner, err := BpfMapInnerMap(m)
	return mimInnerState{InnerErrno: int32(errnoOf(err)), HasInner: inner != nil}, inner
}

// compareOracle fails the test unless got equals the fixture's want.
func compareOracle(t *testing.T, what string, got, want any) {
	t.Helper()

	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got %+v\nwant %+v", what, got, want)
	}
}

// openMim opens map_in_map.bpf.o and returns it with the placeholder
// memfds the process had before, so a test can count the ones the object
// holds.
func openMim(t *testing.T) (*BpfObject, map[int]bool) {
	t.Helper()

	before := placeholderSet(t, nil)
	return openProg(t, mapInMapObject), before
}

// TestMapInMapOpenOracle compares the open of map_in_map.bpf.o with
// libbpf: every map's definition, the inner map of each map of maps with
// the definition its values member gives, the 4-byte value size of the maps
// of maps and the program array, the BTF key type the outer maps keep until
// the load, the EINVAL of BpfMapInnerMap for other maps, one placeholder
// memfd per map and inner map, and the EINVAL of BpfMapSetInnerMapFD on a
// map that holds no maps. The inner maps are not the object's maps, have
// no descriptor BpfMapFD reports and are not created on their own.
func TestMapInMapOpenOracle(t *testing.T) {
	f := readMimFixture(t)
	obj, before := openMim(t)

	got := mimOpen{Placeholders: len(placeholderSet(t, before))}
	for _, m := range objectMaps(obj) {
		state, inner := mimInnerStateOf(m)
		om := mimOpenMap{Def: mimMapDefOf(m), mimInnerState: state}
		if inner != nil {
			def := mimMapDefOf(inner)
			om.Inner = &def
			checkInnerMapPlaceholder(t, obj, inner)
		}
		got.Maps = append(got.Maps, om)
	}
	got.SetInnerErrno = int32(errnoOf(BpfMapSetInnerMapFD(BpfObjectFindMapByName(obj, "result"), -1)))
	compareOracle(t, "open", got, f.Open)
}

// checkInnerMapPlaceholder requires the inner map inner to hold a
// placeholder memfd of its own, which no map of obj has and BpfMapFD does
// not report, and not to be one of obj's maps.
func checkInnerMapPlaceholder(t *testing.T, obj *BpfObject, inner *BpfMap) {
	t.Helper()

	name := BpfMapName(inner)
	if kind := fdKind(inner.fd); kind != "placeholder" {
		t.Errorf("%s: descriptor %d is %s, want a placeholder", name, inner.fd, kind)
	}
	for _, m := range objectMaps(obj) {
		if m.fd == inner.fd {
			t.Errorf("%s: descriptor %d is also %s's", name, inner.fd, BpfMapName(m))
		}
	}
	if fd := BpfMapFD(inner); fd != -1 {
		t.Errorf("%s: BpfMapFD %d, want -1", name, fd)
	}
	if BpfObjectFindMapByName(obj, name) != nil {
		t.Errorf("%s is one of the object's maps", name)
	}
}

// TestMapInMapOpenErrors replays the refused definitions, from the file and
// from memory: values that is not last, a value size other than 4, a type
// other than a zero-sized array of pointers to a struct or, for a program
// array, a function prototype, an inner map without a type or with
// pinning, and a key type whose size conflicts with an earlier key_size
// are EINVAL, and values in another type of map, a plain array included,
// or in an inner map, and a member libbpf does not know, in a map or in an
// inner map, are ENOTSUP, each with libbpf's warning. So are the refused
// slot initializers: a map-in-map slot naming a program or a global
// variable is LIBBPF_ERRNO__RELOC, a hash of maps with an 8-byte key
// EINVAL, and a program array slot naming a .text subprogram ESRCH.
func TestMapInMapOpenErrors(t *testing.T) {
	f := readMimFixture(t)
	for _, want := range f.Errors {
		t.Run(want.Object, func(t *testing.T) {
			_, err := BpfObjectOpenFile(progsDir+"/"+want.Object, nil)
			checkArenaError(t, "open", err, "bpf_object__open", want.OpenErrno, want.OpenWarning)

			data, readErr := os.ReadFile(progsDir + "/" + want.Object)
			mustSucceed(t, "read", readErr)
			_, err = BpfObjectOpenMem(data, nil)
			checkArenaError(t, "open from memory", err, "bpf_object__open", want.OpenErrno, want.OpenWarning)
		})
	}
}

// TestBpfMapInnerMapRefusals checks that BpfMapInnerMap is EINVAL for a nil
// map and for a map that holds no maps, and nil without an error for a map
// of maps without an inner map.
func TestBpfMapInnerMapRefusals(t *testing.T) {
	obj := openProg(t, mapInMapObject)

	_, err := BpfMapInnerMap(nil)
	checkMapOpError(t, "nil map", err, "bpf_map__inner_map", unix.EINVAL)
	_, err = BpfMapInnerMap(BpfObjectFindMapByName(obj, "jump_table"))
	checkMapOpError(t, "program array", err, "bpf_map__inner_map", unix.EINVAL)

	outer := BpfObjectFindMapByName(obj, "outer_array")
	mustSucceed(t, "set the inner map descriptor", BpfMapSetInnerMapFD(outer, -1))
	if inner, err := BpfMapInnerMap(outer); inner != nil || err != nil {
		t.Errorf("after the set: inner map %v, %v, want none", inner, err)
	}
}

// TestBpfMapSetInnerMapFD checks the setter without a load: it destroys the
// inner map from the definition, closing its placeholder, and keeps the
// caller's descriptor, so a second call is EINVAL. A descriptor of -1
// leaves the map without one, so the next call succeeds, as in libbpf. A
// nil map, a map that holds no maps and a map of a closed object are
// EINVAL.
func TestBpfMapSetInnerMapFD(t *testing.T) {
	const op = "bpf_map__set_inner_map_fd"

	obj := openProg(t, mapInMapObject)
	outer := BpfObjectFindMapByName(obj, "outer_hash")
	inner, err := BpfMapInnerMap(outer)
	if err != nil || inner == nil {
		t.Fatalf("inner map %v, %v", inner, err)
	}
	innerFD := inner.fd
	innerID, ok := fdFileID(innerFD)
	if !ok {
		t.Fatalf("inner map descriptor %d is not open", innerFD)
	}

	mustSucceed(t, "set -1", BpfMapSetInnerMapFD(outer, -1))
	if id, ok := fdFileID(innerFD); ok && id == innerID {
		t.Errorf("the inner map's placeholder %d is still open", innerFD)
	}
	if inner.fd != -1 || outer.innerMapFD != -1 {
		t.Errorf("descriptors %d and %d after the set, want -1", inner.fd, outer.innerMapFD)
	}
	mustSucceed(t, "set 7 after -1", BpfMapSetInnerMapFD(outer, 7))
	if outer.innerMapFD != 7 {
		t.Errorf("inner map descriptor %d, want 7", outer.innerMapFD)
	}
	err = BpfMapSetInnerMapFD(outer, 8)
	checkMapOpError(t, "second set", err, op, unix.EINVAL)
	checkMapOpLog(t, "second set", err, "error: inner_map_fd already specified")

	checkMapOpError(t, "nil map", BpfMapSetInnerMapFD(nil, 7), op, unix.EINVAL)
	err = BpfMapSetInnerMapFD(BpfObjectFindMapByName(obj, "result"), 7)
	checkMapOpError(t, "array", err, op, unix.EINVAL)
	checkMapOpLog(t, "array", err, "error: unsupported map type")

	other := openProg(t, mapInMapObject)
	outer = BpfObjectFindMapByName(other, "outer_array")
	BpfObjectClose(other)
	checkMapOpError(t, "closed object", BpfMapSetInnerMapFD(outer, 7), op, unix.EINVAL)
}

// TestInnerMapsClosedWithObject checks that BpfObjectClose closes the inner
// maps' placeholders and drops the inner maps.
func TestInnerMapsClosedWithObject(t *testing.T) {
	obj, err := BpfObjectOpenFile(progsDir+"/"+mapInMapObject, nil)
	mustSucceed(t, "open", err)
	outer := BpfObjectFindMapByName(obj, "outer_unused")
	inner, _ := BpfMapInnerMap(outer)
	fds := map[string]int{BpfMapName(inner): inner.fd}
	ids := fdFileIDs(t, fds)

	BpfObjectClose(obj)
	checkFDsClosed(t, "after close", fds, ids)
	if got, err := BpfMapInnerMap(outer); got != nil || err != nil {
		t.Errorf("after close: inner map %v, %v, want none", got, err)
	}
}

// TestMapSetDefMaxEntries checks that a perf event array without
// max_entries gets one entry per possible CPU, and that other maps and a
// perf event array with entries keep theirs.
func TestMapSetDefMaxEntries(t *testing.T) {
	cpus := libbpfNumPossibleCPUs()
	if cpus <= 0 {
		t.Fatalf("possible CPUs: %d", cpus)
	}
	for _, tc := range []struct {
		mapType          BpfMapType
		maxEntries, want uint32
	}{
		{BPF_MAP_TYPE_PERF_EVENT_ARRAY, 0, uint32(cpus)},
		{BPF_MAP_TYPE_PERF_EVENT_ARRAY, 3, 3},
		{BPF_MAP_TYPE_ARRAY, 0, 0},
	} {
		m := &BpfMap{name: "m", mapType: tc.mapType, maxEntries: tc.maxEntries}
		mustSucceed(t, "set max entries", mapSetDefMaxEntries(m))
		if m.maxEntries != tc.want {
			t.Errorf("type %d with %d entries: %d, want %d", tc.mapType, tc.maxEntries, m.maxEntries, tc.want)
		}
	}
}

// TestLinkerMapDefsMatchInner checks that the linker compares inner maps as
// libbpf's map_defs_match does: a definition with an inner map and one
// without are an "inner map" mismatch, and the inner definitions are
// compared under the name with ".inner".
func TestLinkerMapDefsMatchInner(t *testing.T) {
	spec, err := btf.Parse(readELFSection(t, progsDir+"/"+mapInMapObject, ".BTF"), binary.LittleEndian)
	mustSucceed(t, "parse .BTF", err)
	v := spec.Find("outer_array", btf.KindVar)
	if v == nil {
		t.Fatal("no VAR outer_array")
	}
	def, err := linkerMapDef(spec, v.ID, "outer_array")
	mustSucceed(t, "linkerMapDef", err)
	if def.innerMap == nil || def.innerMap.name != "outer_array.inner" || def.valueSize != 4 {
		t.Fatalf("definition %+v, want a 4-byte value and the inner map outer_array.inner", def)
	}
	mustSucceed(t, "same definition", mapDefsMatch("m", spec, def, spec, def))

	noInner := *def
	noInner.innerMap = nil
	checkLinkerMismatch(t, mapDefsMatch("m", spec, def, spec, &noInner), "global 'm': map inner map mismatch")

	otherInner := *def.innerMap
	otherInner.maxEntries++
	bigger := *def
	bigger.innerMap = &otherInner
	checkLinkerMismatch(t, mapDefsMatch("m", spec, def, spec, &bigger), "global 'm.inner': map max_entries mismatch")
}

func checkLinkerMismatch(t *testing.T, err error, want string) {
	t.Helper()

	if !errors.Is(err, unix.EINVAL) || !strings.Contains(err.Error(), want) {
		t.Errorf("mapDefsMatch = %v, want EINVAL with %q", err, want)
	}
}
