// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// maPinRoot creates a pin root on bpffs for the test and removes it, with
// whatever is pinned under it, when the test ends.
func maPinRoot(t *testing.T) string {
	t.Helper()

	root := bpffsTempDir(t, "gobpfgo-map-attrs-")
	t.Cleanup(func() { os.RemoveAll(root) })
	return root
}

// openPinned opens name with root as its PinRootPath until the test ends.
func openPinned(t *testing.T, name, root string) *BpfObject {
	t.Helper()
	return openProgOpts(t, name, &BpfObjectOpenOpts{PinRootPath: &root})
}

// maPins records the pins of each map of obj, with root as maRootTag.
func maPins(obj *BpfObject, root string) []maPin {
	var pins []maPin
	for _, m := range objectMaps(obj) {
		path := BpfMapPinPath(m)
		_, statErr := os.Stat(path)
		pins = append(pins, maPin{
			Name:      BpfMapName(m),
			PinPath:   rootText(root, path),
			IsPinned:  BpfMapIsPinned(m),
			PinExists: path != "" && statErr == nil,
		})
	}
	return pins
}

// mapID returns the kernel id of the map behind m's descriptor.
func mapID(t *testing.T, m *BpfMap) uint32 {
	t.Helper()

	info, err := sys.MapInfoByFD(BpfMapFD(m))
	mustSucceed(t, "info of "+BpfMapName(m), err)
	return info.ID
}

// loadMapPin opens map_pin.bpf.o under root, limits count_pinned to this
// process and loads it, skipping when bpf() is not permitted.
func loadMapPin(t *testing.T, root string) *BpfObject {
	t.Helper()

	obj := openPinned(t, mapPinObject, root)
	setMimTargetTgid(t, obj)
	loadOrSkip(t, obj)
	return obj
}

// readPinned returns pinned[0] of obj.
func readPinned(t *testing.T, obj *BpfObject) uint64 {
	t.Helper()

	value := make([]byte, 8)
	mustSucceed(t, "read pinned", BpfMapLookupElem(BpfObjectFindMapByName(obj, "pinned"), make([]byte, 4), value, 0))
	return binary.NativeEndian.Uint64(value)
}

// runCountPinned attaches count_pinned, calls getppid once and returns
// pinned[0] after it.
func runCountPinned(t *testing.T, obj *BpfObject) uint64 {
	t.Helper()

	link, err := BpfProgramAttach(BpfObjectFindProgramByName(obj, "count_pinned"))
	mustSucceed(t, "attach count_pinned", err)
	unix.Getppid()
	BpfLinkDestroy(link)
	return readPinned(t, obj)
}

// mapPinFirst loads map_pin.bpf.o under the empty root, which creates and
// pins pinned, records what the map-attrs scenario prints for it, and
// returns pinned's kernel id. The map stays pinned after the close.
func mapPinFirst(t *testing.T, root string) (maFirst, uint32) {
	t.Helper()

	obj := loadMapPin(t, root)
	defer BpfObjectClose(obj)
	pinned := BpfObjectFindMapByName(obj, "pinned")
	got := maFirst{
		Maps:             maPins(obj, root),
		SetMapExtraErrno: int32(errnoOf(BpfMapSetMapExtra(pinned, 1))),
		SetNumaNodeErrno: int32(errnoOf(BpfMapSetNumaNode(pinned, 1))),
	}
	start := binary.NativeEndian.AppendUint64(nil, maPinnedStart)
	mustSucceed(t, "store pinned[0]", BpfMapUpdateElem(pinned, make([]byte, 4), start, 0))
	got.Count = runCountPinned(t, obj)
	return got, mapID(t, pinned)
}

// mapPinReuse loads map_pin.bpf.o again under root, which takes the map
// the first load pinned, with id firstID.
func mapPinReuse(t *testing.T, root string, firstID uint32) maReuse {
	t.Helper()

	obj := loadMapPin(t, root)
	defer BpfObjectClose(obj)
	pinned := BpfObjectFindMapByName(obj, "pinned")
	got := maReuse{
		Maps:    maPins(obj, root),
		Pinned:  maMapAttrsOf(pinned),
		SameMap: mapID(t, pinned) == firstID,
		Count:   readPinned(t, obj),
	}
	got.CountAfterRun = runCountPinned(t, obj)
	return got
}

// loadWarning returns the errno of err and the log of an *Error with root
// as maRootTag, as the map-attrs scenario prints a load's errno and
// libbpf's first warning.
func loadWarning(err error, root string) (int32, string) {
	var lerr *Error
	if errors.As(err, &lerr) {
		return int32(errnoOf(err)), rootText(root, lerr.Log)
	}
	return int32(errnoOf(err)), ""
}

// mapPinMismatch loads map_pin_mismatch.bpf.o under root, whose pinned
// does not match the map pinned there.
func mapPinMismatch(t *testing.T, root string) maMismatch {
	t.Helper()

	obj := openPinned(t, mapMismatchObject, root)
	got := maMismatch{Object: mapMismatchObject}
	got.LoadErrno, got.LoadWarning = loadWarning(BpfObjectLoad(obj), root)
	got.Maps = maPins(obj, root)
	return got
}

// pinNewMap creates a map of type, key and value size, entries and
// map_extra extra and pins it at path; the pin keeps the map.
func pinNewMap(t *testing.T, path string, mapType BpfMapType, keySize, valueSize, entries uint32, extra uint64) {
	t.Helper()

	fd, err := BpfMapCreate(mapType, filepath.Base(path), keySize, valueSize, entries, &BpfMapCreateOpts{MapExtra: extra})
	mustSucceed(t, "create a map for "+path, err)
	defer unix.Close(fd)
	mustSucceed(t, "pin "+path, sys.ObjPin(fd, path, 0))
}

// mapPinReusedMismatch pins an array of fresh's definition at <root>/fresh
// and loads map_pin_mismatch.bpf.o under root again: the load takes that
// array, then refuses pinned, and fresh keeps its pin.
func mapPinReusedMismatch(t *testing.T, root string) maMismatch {
	t.Helper()

	pinNewMap(t, filepath.Join(root, "fresh"), BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0)
	obj := openPinned(t, mapMismatchObject, root)
	var got maMismatch
	got.LoadErrno, got.LoadWarning = loadWarning(BpfObjectLoad(obj), root)
	got.Maps = maPins(obj, root)
	return got
}

// mapPinSetPinPath loads map_pin.bpf.o under root with pinned's pin path
// cleared and unpinned given <root>/unpinned_custom, then pins its maps
// with BpfObjectPinMaps with their own paths and under <root>/all.
func mapPinSetPinPath(t *testing.T, root string, firstID uint32) maSetPinPath {
	t.Helper()

	obj := openPinned(t, mapPinObject, root)
	custom := filepath.Join(root, "unpinned_custom")
	mustSucceed(t, "clear pinned's pin path", BpfMapSetPinPath(BpfObjectFindMapByName(obj, "pinned"), nil))
	mustSucceed(t, "set unpinned's pin path", BpfMapSetPinPath(BpfObjectFindMapByName(obj, "unpinned"), &custom))
	setMimTargetTgid(t, obj)
	loadOrSkip(t, obj)

	all := filepath.Join(root, "all")
	got := maSetPinPath{
		Maps:    maPins(obj, root),
		SameMap: mapID(t, BpfObjectFindMapByName(obj, "pinned")) == firstID,
	}
	got.PinMaps.OwnErrno = int32(errnoOf(BpfObjectPinMaps(obj, nil)))
	got.PinMaps.Maps = maPins(obj, root)
	got.PinMaps.AllErrno = int32(errnoOf(BpfObjectPinMaps(obj, &all)))
	got.PinMaps.AfterAll.Maps = maPins(obj, root)
	return got
}

// TestMapPinLoadOracle runs the pin cases of the map-attrs scenario under
// a new pin root on bpffs and compares each with libbpf. The first load of
// map_pin.bpf.o creates pinned and pins it at <root>/pinned, and its
// map_extra and NUMA node can no longer be set. The second load takes that
// map: the same kernel map, still holding what count_pinned counted, which
// count_pinned of the new load keeps counting. map_pin_mismatch.bpf.o's
// pinned has 8 entries, so its load fails with EINVAL and libbpf's
// message, and unpins fresh, which it had created and pinned, while the
// first load's pin stays; with an array pinned as fresh first, the failed
// load reuses it and leaves its pin. A pin path cleared before the load
// leaves pinned a new unpinned map, and one set on unpinned pins it there.
// BpfObjectPinMaps with the maps' own paths keeps them; under <root>/all it
// pins pinned and plain, refuses unpinned's own path with EINVAL and
// unpins both again.
func TestMapPinLoadOracle(t *testing.T) {
	f := readMaFixture(t)
	root := maPinRoot(t)

	first, firstID := mapPinFirst(t, root)
	compareOracle(t, "first load", first, f.First)
	compareOracle(t, "reuse", mapPinReuse(t, root, firstID), f.Reuse)
	compareOracle(t, "mismatch", mapPinMismatch(t, root), f.Mismatch)
	compareOracle(t, "reused mismatch", mapPinReusedMismatch(t, root), f.ReusedMismatch)
	compareOracle(t, "set pin path", mapPinSetPinPath(t, root, firstID), f.SetPinPath)
}

// TestMapPinNotBpffsOracle loads map_pin.bpf.o with a pin root that is
// not on bpffs and compares with libbpf: the load creates pinned, its pin
// fails with EINVAL and libbpf's first warning, and nothing is pinned.
func TestMapPinNotBpffsOracle(t *testing.T) {
	f := readMaFixture(t)
	root := t.TempDir()
	obj := openPinned(t, mapPinObject, root)
	setMimTargetTgid(t, obj)
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)

	got := maPinnedLoad{IsPinned: BpfMapIsPinned(BpfObjectFindMapByName(obj, "pinned"))}
	got.LoadErrno, got.LoadWarning = loadWarning(err, root)
	got.LoadWarning = strings.Replace(got.LoadWarning, maRootTag, maTmpTag, 1)
	compareOracle(t, "pin root off bpffs", got, f.NotBpffs)
}

// keepOnly leaves every map of map_attrs.bpf.o's obj but keep out of the
// load.
func keepOnly(t *testing.T, obj *BpfObject, keep string) {
	t.Helper()

	for _, name := range mapAttrsMaps {
		if name != keep {
			mustSucceed(t, "leave "+name+" out", BpfMapSetAutocreate(BpfObjectFindMapByName(obj, name), false))
		}
	}
}

// skipWithoutMapType skips the test on a kernel without maps of type t,
// and when bpf() is not permitted.
func skipWithoutMapType(t *testing.T, mapType BpfMapType) {
	t.Helper()

	ok, err := LibbpfProbeBpfMapType(mapType)
	skipIfNotPermitted(t, err)
	if err != nil {
		t.Fatalf("probe map type %d: %v", mapType, err)
	}
	if !ok {
		t.Skipf("kernel has no map type %d", mapType)
	}
}

// objectBTFID returns the kernel id of the BTF the load of obj loaded, or
// 0 when it loaded none.
func objectBTFID(t *testing.T, obj *BpfObject) uint32 {
	t.Helper()

	if obj.btfFD < 0 {
		return 0
	}
	info, err := sys.BtfInfoByFD(obj.btfFD, nil, nil)
	mustSucceed(t, "object BTF info", err)
	return info.ID
}

// maKernelMapOf records what BpfMapInfoByFD reports for m, with btfID the
// id of its object's BTF.
func maKernelMapOf(t *testing.T, m *BpfMap, btfID uint32) maKernelMap {
	t.Helper()

	info, err := BpfMapInfoByFD(BpfMapFD(m))
	mustSucceed(t, "info of "+BpfMapName(m), err)
	return maKernelMap{
		Name:                  BpfMapName(m),
		Type:                  info.Type,
		KeySize:               info.KeySize,
		ValueSize:             info.ValueSize,
		MaxEntries:            info.MaxEntries,
		MapFlags:              info.MapFlags,
		KernelName:            info.Name,
		Ifindex:               info.Ifindex,
		BtfVmlinuxValueTypeID: info.BtfVmlinuxValueTypeID,
		NetnsDev:              info.NetnsDev,
		NetnsIno:              info.NetnsIno,
		ObjectBTF:             info.BtfID != 0 && info.BtfID == btfID,
		BtfKeyTypeID:          info.BtfKeyTypeID,
		BtfValueTypeID:        info.BtfValueTypeID,
		BtfVmlinuxID:          info.BtfVmlinuxID,
		MapExtra:              info.MapExtra,
	}
}

// maKernelMaps records the kernel's info of each map of the loaded obj that
// the load created.
func maKernelMaps(t *testing.T, obj *BpfObject) []maKernelMap {
	t.Helper()

	btfID := objectBTFID(t, obj)
	var maps []maKernelMap
	for _, m := range objectMaps(obj) {
		if BpfMapAutocreate(m) {
			maps = append(maps, maKernelMapOf(t, m, btfID))
		}
	}
	return maps
}

// TestMapAttrsLoadOracle loads map_attrs.bpf.o without far_arena and with
// bloom_ulong's map_extra set to 7, and compares with libbpf: the kernel
// created numa with BPF_F_NUMA_NODE and each bloom filter with its
// map_extra, BpfMapInfoByFD reports each map's sizes, flags, name, object
// BTF and key and value types as bpf_map_get_info_by_fd does, and both
// setters are EBUSY after the load. Bloom filters need Linux 5.16.
func TestMapAttrsLoadOracle(t *testing.T) {
	skipWithoutMapType(t, BPF_MAP_TYPE_BLOOM_FILTER)
	f := readMaFixture(t)
	obj := openProg(t, mapAttrsObject)
	mustSucceed(t, "leave far_arena out", BpfMapSetAutocreate(BpfObjectFindMapByName(obj, "far_arena"), false))

	got := maAttrs{SetMapExtraErrno: int32(errnoOf(BpfMapSetMapExtra(BpfObjectFindMapByName(obj, "bloom_ulong"), maSetExtra)))}
	for _, m := range objectMaps(obj) {
		got.Maps = append(got.Maps, maMapAttrsOf(m))
	}
	loadOrSkip(t, obj)
	got.KernelMaps = maKernelMaps(t, obj)
	got.SetMapExtraAfterErrno = int32(errnoOf(BpfMapSetMapExtra(BpfObjectFindMapByName(obj, "bloom"), 1)))
	got.SetNumaNodeAfterErrno = int32(errnoOf(BpfMapSetNumaNode(BpfObjectFindMapByName(obj, "numa"), 1)))
	compareOracle(t, "attrs", got, f.Attrs)
}

// TestMapReuseFDMapExtraOracle gives map_attrs.bpf.o's bloom a bloom
// filter with map_extra 9 through BpfMapReuseFD and compares with libbpf:
// bloom takes the map_extra and can no longer set one.
func TestMapReuseFDMapExtraOracle(t *testing.T) {
	skipWithoutMapType(t, BPF_MAP_TYPE_BLOOM_FILTER)
	f := readMaFixture(t)
	fd, err := BpfMapCreate(BPF_MAP_TYPE_BLOOM_FILTER, "gobpfgo_bloom", 0, 4, 16, &BpfMapCreateOpts{MapExtra: maReusedExtra})
	mustSucceed(t, "create a bloom filter", err)
	defer unix.Close(fd)

	bloom := BpfObjectFindMapByName(openProg(t, mapAttrsObject), "bloom")
	got := maReuseFD{ReuseErrno: int32(errnoOf(BpfMapReuseFD(bloom, fd)))}
	got.MapExtra = BpfMapMapExtra(bloom)
	got.SetMapExtraErrno = int32(errnoOf(BpfMapSetMapExtra(bloom, 1)))
	compareOracle(t, "reuse fd", got, f.ReuseFD)
}

// TestMapNumaNodeLoadOracle loads map_attrs.bpf.o's numa alone on a NUMA
// node no machine has and compares with libbpf: the kernel, which reads
// the node because of BPF_F_NUMA_NODE, refuses the map with EINVAL.
func TestMapNumaNodeLoadOracle(t *testing.T) {
	f := readMaFixture(t)
	obj := openProg(t, mapAttrsObject)
	keepOnly(t, obj, "numa")
	numa := BpfObjectFindMapByName(obj, "numa")

	got := maNuma{SetNumaNodeErrno: int32(errnoOf(BpfMapSetNumaNode(numa, maOfflineNode)))}
	got.NumaNode = BpfMapNumaNode(numa)
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	got.LoadErrno = int32(errnoOf(err))
	compareOracle(t, "numa", got, f.Numa)
}

// TestMapExtraReuseOracle loads map_attrs.bpf.o's bloom alone with a pin
// path where a bloom filter with its own map_extra is pinned, and with one
// where a bloom filter with another is, and compares with libbpf: the load
// takes the first and refuses the second with EINVAL and libbpf's message.
func TestMapExtraReuseOracle(t *testing.T) {
	skipWithoutMapType(t, BPF_MAP_TYPE_BLOOM_FILTER)
	f := readMaFixture(t)
	root := maPinRoot(t)
	load := func(name string, extra uint64) maPinnedLoad {
		path := filepath.Join(root, name)
		pinNewMap(t, path, BPF_MAP_TYPE_BLOOM_FILTER, 0, 4, 16, extra)
		obj := openProg(t, mapAttrsObject)
		keepOnly(t, obj, "bloom")
		bloom := BpfObjectFindMapByName(obj, "bloom")
		mustSucceed(t, "set bloom's pin path", BpfMapSetPinPath(bloom, &path))
		var got maPinnedLoad
		got.LoadErrno, got.LoadWarning = loadWarning(BpfObjectLoad(obj), root)
		got.IsPinned = BpfMapIsPinned(bloom)
		return got
	}

	got := maExtraReuse{Same: load("bloom_same", maBloomExtra), Other: load("bloom_other", maOtherExtra)}
	compareOracle(t, "map_extra reuse", got, f.ExtraReuse)
}

// TestMapExtraArenaLoad loads map_attrs.bpf.o's far_arena alone with a pin
// path: its map_extra, 1 << 44, stays the map's, but the arena is created
// without it and mapped where the kernel places it, so the kernel reports 0
// and BpfMapInitialValue returns the mapping, empty since the object has no
// __arena variables. A second load takes the pinned arena, since the reuse
// compares the map_extra the arena is created with. libbpf maps it at that
// address instead. Arenas need Linux 6.9.
func TestMapExtraArenaLoad(t *testing.T) {
	skipWithoutMapType(t, BPF_MAP_TYPE_ARENA)
	path := filepath.Join(maPinRoot(t), "far_arena")
	load := func() *BpfMap {
		obj := openProg(t, mapAttrsObject)
		keepOnly(t, obj, "far_arena")
		arena := BpfObjectFindMapByName(obj, "far_arena")
		mustSucceed(t, "set far_arena's pin path", BpfMapSetPinPath(arena, &path))
		loadOrSkip(t, obj)
		return arena
	}

	arena := load()
	info, err := sys.MapInfoByFD(BpfMapFD(arena))
	mustSucceed(t, "arena info", err)
	if BpfMapMapExtra(arena) != 1<<44 || info.MapExtra != 0 || BpfMapInitialValue(arena) == nil {
		t.Errorf("map_extra %#x, kernel map_extra %#x, mapped %t", BpfMapMapExtra(arena), info.MapExtra, BpfMapInitialValue(arena) != nil)
	}
	if reused := load(); !BpfMapIsPinned(reused) || mapID(t, reused) != info.ID {
		t.Errorf("second load: pinned %t, id %d, want the first load's %d", BpfMapIsPinned(reused), mapID(t, reused), info.ID)
	}
}
