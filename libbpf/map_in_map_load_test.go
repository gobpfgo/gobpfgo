// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// The values the inner maps hold for read_inner to copy into result, as
// the map-in-map oracle scenario puts them there.
const (
	mimArrayValue = 0x1234
	mimHashValue  = 0x5678
	mimSetValue   = 0x9abc
)

// skipWithoutMapInMap skips the test on a kernel without arrays and hashes
// of maps, and when bpf() is not permitted.
func skipWithoutMapInMap(t *testing.T) {
	t.Helper()

	for _, mapType := range []BpfMapType{BPF_MAP_TYPE_ARRAY_OF_MAPS, BPF_MAP_TYPE_HASH_OF_MAPS} {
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

// setMimTargetTgid limits read_inner of obj to this process.
func setMimTargetTgid(t *testing.T, obj *BpfObject) {
	t.Helper()

	tgid := binary.NativeEndian.AppendUint32(nil, uint32(os.Getpid()))
	mustSucceed(t, "set target_tgid", BpfMapSetInitialValue(BpfObjectFindMapByName(obj, ".rodata"), tgid))
}

// mimKernelMaps records the kernel's info of each map of the loaded obj,
// and what BpfMapInnerMap returns for it.
func mimKernelMaps(t *testing.T, obj *BpfObject) []mimKernelMap {
	t.Helper()

	var maps []mimKernelMap
	for _, m := range objectMaps(obj) {
		info, err := sys.MapInfoByFD(BpfMapFD(m))
		mustSucceed(t, "info of "+BpfMapName(m), err)
		state, _ := mimInnerStateOf(m)
		maps = append(maps, mimKernelMap{
			Name:           BpfMapName(m),
			KernelName:     info.Name,
			Type:           info.Type,
			KeySize:        info.KeySize,
			ValueSize:      info.ValueSize,
			MaxEntries:     info.MaxEntries,
			MapFlags:       info.MapFlags,
			BtfKeyTypeID:   info.BtfKeyTypeID,
			BtfValueTypeID: info.BtfValueTypeID,
			mimInnerState:  state,
		})
	}
	return maps
}

// newInnerArray creates an array of one element of valueSize bytes whose
// first four hold value, and closes it when the test ends.
func newInnerArray(t *testing.T, name string, valueSize, value uint32) int {
	t.Helper()

	fd, err := BpfMapCreate(BPF_MAP_TYPE_ARRAY, name, 4, valueSize, 1, nil)
	mustSucceed(t, "create "+name, err)
	t.Cleanup(func() { unix.Close(fd) })
	data := make([]byte, valueSize)
	binary.NativeEndian.PutUint32(data, value)
	mustSucceed(t, "fill "+name, sys.MapUpdateElem(fd, make([]byte, 4), data, 0))
	return fd
}

// insertInner creates an inner array of valueSize bytes holding value, puts
// it in slot 0 of outer and records the update's errno and whether a lookup
// of the slot returns the inner map's id.
func insertInner(t *testing.T, outer *BpfMap, valueSize, value uint32) mimInsert {
	t.Helper()

	fd := newInnerArray(t, "gobpfgo_inner", valueSize, value)
	slot := make([]byte, 4)
	err := BpfMapUpdateElem(outer, slot, binary.NativeEndian.AppendUint32(nil, uint32(fd)), 0)
	got := mimInsert{UpdateErrno: int32(errnoOf(err))}
	if err != nil {
		return got
	}

	info, err := sys.MapInfoByFD(fd)
	mustSucceed(t, "inner map info", err)
	id := make([]byte, 4)
	isInner := BpfMapLookupElem(outer, slot, id, 0) == nil && binary.NativeEndian.Uint32(id) == info.ID
	got.LookupIsInner = &isInner
	return got
}

// runReadInner attaches read_inner, calls getppid once and returns the two
// values it copied into result.
func runReadInner(t *testing.T, obj *BpfObject) [2]uint32 {
	t.Helper()

	link, err := BpfProgramAttach(BpfObjectFindProgramByName(obj, "read_inner"))
	mustSucceed(t, "attach read_inner", err)
	unix.Getppid()
	BpfLinkDestroy(link)

	var values [2]uint32
	result := BpfObjectFindMapByName(obj, "result")
	for i := range values {
		value := make([]byte, 4)
		mustSucceed(t, "read result", BpfMapLookupElem(result, binary.NativeEndian.AppendUint32(nil, uint32(i)), value, 0))
		values[i] = binary.NativeEndian.Uint32(value)
	}
	return values
}

// TestMapInMapLoadOracle loads map_in_map.bpf.o and compares it with
// libbpf: the kernel's maps, the array and hash of maps with 4-byte keys
// and values and without BTF, no inner map and no placeholder left, since
// the load created each inner map before its outer map and destroyed it
// after, and the EINVAL of BpfMapSetInnerMapFD then. An array of the
// template's shape goes into slot 0 of each outer map, and a lookup of the
// slot returns its id; an array of 8-byte values does not fit the template
// and is EINVAL. read_inner then reads both inner arrays through
// bpf_map_lookup_elem.
func TestMapInMapLoadOracle(t *testing.T) {
	skipWithoutMapInMap(t)
	f := readMimFixture(t)
	obj, before := openMim(t)
	setMimTargetTgid(t, obj)
	loadOrSkip(t, obj)

	outerArray := BpfObjectFindMapByName(obj, "outer_array")
	got := mimLoad{
		Placeholders:  len(placeholderSet(t, before)),
		Maps:          mimKernelMaps(t, obj),
		SetInnerErrno: int32(errnoOf(BpfMapSetInnerMapFD(outerArray, -1))),
		Array:         insertInner(t, outerArray, 4, mimArrayValue),
		Hash:          insertInner(t, BpfObjectFindMapByName(obj, "outer_hash"), 4, mimHashValue),
		Mismatch:      insertInner(t, outerArray, 8, mimSetValue),
	}
	got.Result = runReadInner(t, obj)
	compareOracle(t, "load", got, f.Load)
}

// TestMapInMapSetInnerMapFDOracle gives outer_array an array of one 8-byte
// value as its inner map template with BpfMapSetInnerMapFD before the load,
// and compares with libbpf: the set closes the definition's inner map and
// its placeholder, a second set is EINVAL, and after the load outer_array
// takes arrays of the set shape, which read_inner reads, and refuses the
// definition's shape, while outer_hash keeps its own template.
func TestMapInMapSetInnerMapFDOracle(t *testing.T) {
	skipWithoutMapInMap(t)
	f := readMimFixture(t)
	obj, before := openMim(t)
	outerArray := BpfObjectFindMapByName(obj, "outer_array")
	fd := newInnerArray(t, "gobpfgo_set", 8, 0)

	got := mimSetInner{PlaceholdersBefore: len(placeholderSet(t, before))}
	got.SetErrno = int32(errnoOf(BpfMapSetInnerMapFD(outerArray, fd)))
	got.PlaceholdersAfter = len(placeholderSet(t, before))
	got.mimInnerState, _ = mimInnerStateOf(outerArray)
	got.SecondSetErrno = int32(errnoOf(BpfMapSetInnerMapFD(outerArray, fd)))
	setMimTargetTgid(t, obj)
	loadOrSkip(t, obj)
	got.Maps = mimKernelMaps(t, obj)
	got.Template = insertInner(t, outerArray, 4, mimArrayValue)
	got.SetShape = insertInner(t, outerArray, 8, mimSetValue)
	got.Hash = insertInner(t, BpfObjectFindMapByName(obj, "outer_hash"), 4, mimHashValue)
	got.Result = runReadInner(t, obj)
	compareOracle(t, "set inner map", got, f.SetInner)
}

// TestMapInMapUnusedOracle leaves outer_unused out of the load and compares
// with libbpf: it keeps its placeholder and its inner map's, and since it
// was not created from the inner map, BpfMapSetInnerMapFD still succeeds
// after the load and closes the inner map's placeholder.
func TestMapInMapUnusedOracle(t *testing.T) {
	skipWithoutMapInMap(t)
	f := readMimFixture(t)
	obj, before := openMim(t)
	outerUnused := BpfObjectFindMapByName(obj, "outer_unused")
	setMimTargetTgid(t, obj)
	mustSucceed(t, "turn outer_unused off", BpfMapSetAutocreate(outerUnused, false))
	loadOrSkip(t, obj)

	got := mimUnused{Placeholders: len(placeholderSet(t, before))}
	got.mimInnerState, _ = mimInnerStateOf(outerUnused)
	got.SetInnerErrno = int32(errnoOf(BpfMapSetInnerMapFD(outerUnused, -1)))
	got.PlaceholdersAfterSet = len(placeholderSet(t, before))
	compareOracle(t, "unused", got, f.Unused)
}

// TestMapInMapFailedLoadOracle loads map_in_map_bad_inner.bpf.o, whose
// inner map the kernel refuses, and compares with libbpf: the load fails
// with the kernel's EINVAL and libbpf's message, the failed inner map keeps
// its placeholder after the load closed every map's descriptor, and
// BpfMapSetInnerMapFD then succeeds and closes it.
func TestMapInMapFailedLoadOracle(t *testing.T) {
	skipWithoutMapInMap(t)
	f := readMimFixture(t)
	before := placeholderSet(t, nil)
	obj := openProg(t, f.Failed.Object)
	outer := BpfObjectFindMapByName(obj, "bad_outer")

	got := mimFailed{Object: f.Failed.Object, OpenPlaceholders: len(placeholderSet(t, before))}
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	got.LoadErrno = int32(errnoOf(err))
	var lerr *Error
	if errors.As(err, &lerr) {
		got.LoadWarning = lerr.Log
	}
	got.Placeholders = len(placeholderSet(t, before))
	got.mimInnerState, _ = mimInnerStateOf(outer)
	got.SetInnerErrno = int32(errnoOf(BpfMapSetInnerMapFD(outer, -1)))
	got.PlaceholdersAfterSet = len(placeholderSet(t, before))
	compareOracle(t, "failed load", got, f.Failed)
}
