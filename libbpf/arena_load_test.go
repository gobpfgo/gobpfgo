// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// skipWithoutArena skips the test on a kernel without BPF arenas, Linux 6.9
// and newer, and when bpf() is not permitted.
func skipWithoutArena(t *testing.T) {
	t.Helper()

	ok, err := LibbpfProbeBpfMapType(BPF_MAP_TYPE_ARENA)
	skipIfNotPermitted(t, err)
	if err != nil {
		t.Fatalf("probe the ARENA map type: %v", err)
	}
	if !ok {
		t.Skip("kernel has no BPF arena")
	}
}

// arenaPlacement is what the fixture's arena bytes become for this load:
// the fixture's bytes when the port placed the globals where the fixture's
// libbpf did, the start and the end of the arena swapped otherwise. The
// globals take less than a page and the arena has two, so the two places
// never overlap.
type arenaPlacement struct {
	moved bool
}

func (p arenaPlacement) headTail(t *testing.T, head, tail string) (wantHead, wantTail []byte) {
	t.Helper()

	wantHead, wantTail = mustDecodeHex(t, head), mustDecodeHex(t, tail)
	if p.moved {
		return wantTail, wantHead
	}
	return wantHead, wantTail
}

// arenaEnd returns the end of the arena of m where the load places size
// bytes of globals at the end.
func arenaEnd(m *BpfMap, size int) []byte {
	start := len(m.mmaped) - roundup(size, os.Getpagesize())
	return m.mmaped[start : start+size]
}

// openArenaForLoad opens arena.bpf.o, limits its programs to this process
// and sets the oracle's image on the ARENA map.
func openArenaForLoad(t *testing.T) (*BpfObject, *BpfMap, []byte) {
	t.Helper()

	obj := openProg(t, arenaObject)
	rodata := BpfObjectFindMapByName(obj, ".rodata")
	tgid := binary.NativeEndian.AppendUint32(nil, uint32(os.Getpid()))
	mustSucceed(t, "set target_tgid", BpfMapSetInitialValue(rodata, tgid))
	m := findArenaMap(t, obj)
	image, _, errno := setArenaImage(t, m)
	if errno != 0 {
		t.Fatalf("set the arena image: errno %d", errno)
	}
	return obj, m, image
}

// TestArenaLoadOracle loads arena.bpf.o and compares it with libbpf: the
// kernel's ARENA map, the mapped arena with the image the open set, at the
// start of the arena or at its end as the kernel allows, the initial value
// as live arena memory, the maps the kernel bound to each program, the
// arena included through the fd array, and the final code. The pointer a
// global __arena variable stores holds an address of this process, so it
// is compared with its target in the mapping instead of the fixture. One
// getppid then runs both programs, which read and write the globals in the
// arena, one through that pointer, and record what they read in .bss.
func TestArenaLoadOracle(t *testing.T) {
	skipWithoutArena(t)
	f := readArenaFixture(t)
	obj, m, image := openArenaForLoad(t)
	ptrs := slices.Clone(m.arenaPtrs)
	loadOrSkip(t, obj)

	place := arenaPlacement{moved: obj.arenaDataOff != fixtureArenaDataOff(t, f)}
	t.Logf("globals at arena offset %d, the fixture's at %d", obj.arenaDataOff, fixtureArenaDataOff(t, f))
	checkLoadedArenaMap(t, m, f.Arena)
	if len(m.mmaped) != arenaMmapSize(m) {
		t.Fatalf("arena mapping of %d bytes, want %d", len(m.mmaped), arenaMmapSize(m))
	}
	if got := m.mmaped[obj.arenaDataOff : obj.arenaDataOff+len(image)]; !bytes.Equal(maskArenaPtrs(got, ptrs), maskArenaPtrs(image, ptrs)) {
		t.Errorf("arena at offset %d = %x, want the image %x", obj.arenaDataOff, got, image)
	}
	checkArenaPtrs(t, "after the load", m, ptrs, image, obj.arenaDataOff)
	head, tail := place.headTail(t, f.Arena.InitialValue, f.Arena.Tail)
	checkArenaBytes(t, "after the load", m, head, tail, ptrs, obj.arenaDataOff != 0)
	checkMapOpError(t, "set after the load", BpfMapSetInitialValue(m, image), "bpf_map__set_initial_value", unix.EBUSY)
	checkArenaPrograms(t, obj, f, place)

	runArenaPrograms(t, obj)
	if got, want := bssValue(t, obj), mustDecodeHex(t, f.Run.Bss); !bytes.Equal(got, want) {
		t.Errorf(".bss after the run = %x, want %x", got, want)
	}
	head, tail = place.headTail(t, f.Run.InitialValue, f.Run.Tail)
	checkArenaBytes(t, "after the run", m, head, tail, ptrs, obj.arenaDataOff != 0)
	checkArenaPtrs(t, "after the run", m, ptrs, image, obj.arenaDataOff)
}

// checkLoadedArenaMap compares the kernel's info of the ARENA map m with
// the fixture's.
func checkLoadedArenaMap(t *testing.T, m *BpfMap, want arenaLoaded) {
	t.Helper()

	info, err := sys.MapInfoByFD(BpfMapFD(m))
	mustSucceed(t, "map info", err)
	got := arenaLoaded{Type: info.Type, KeySize: info.KeySize, ValueSize: info.ValueSize, MaxEntries: info.MaxEntries, MapFlags: info.MapFlags}
	want.InitialValue, want.SetErrno, want.Tail = "", 0, ""
	if got != want {
		t.Errorf("kernel map info = %+v, want %+v", got, want)
	}
}

// checkArenaBytes requires BpfMapInitialValue of the ARENA map m, the start
// of the arena, to be head and the end of the arena to be tail, the
// pointers in ptrs aside in the end that holds the globals, the end of the
// arena when atEnd is set.
func checkArenaBytes(t *testing.T, what string, m *BpfMap, head, tail []byte, ptrs []arenaPtr, atEnd bool) {
	t.Helper()

	mask := func(b []byte, globals bool) []byte {
		if globals {
			return maskArenaPtrs(b, ptrs)
		}
		return b
	}
	if got := BpfMapInitialValue(m); !bytes.Equal(mask(got, !atEnd), mask(head, !atEnd)) {
		t.Errorf("%s: initial value %x, want %x", what, got, head)
	}
	if got := arenaEnd(m, len(tail)); !bytes.Equal(mask(got, atEnd), mask(tail, atEnd)) {
		t.Errorf("%s: end of the arena %x, want %x", what, got, tail)
	}
}

// checkArenaPtrs requires each pointer in ptrs, in the arena of m with the
// globals at off, to hold the address of its target in the mapping: the
// mapping's address, plus off, the target's offset and the value image
// stored there.
func checkArenaPtrs(t *testing.T, what string, m *BpfMap, ptrs []arenaPtr, image []byte, off int) {
	t.Helper()

	if len(ptrs) == 0 {
		t.Fatalf("%s: the arena stores no pointer", what)
	}
	start := sys.AddrOf(m.mmaped)
	for _, p := range ptrs {
		want := start + uint64(off+p.target) + binary.NativeEndian.Uint64(image[p.at:])
		if got := binary.NativeEndian.Uint64(m.mmaped[off+p.at:]); got != want {
			t.Errorf("%s: pointer at %d = %#x, want %#x", what, p.at, got, want)
		}
	}
}

// checkArenaPrograms compares each program's final code, map descriptors
// normalized and arena loads moved with the placement, with the fixture's,
// and the number of maps the kernel bound to it. With fd_array_cnt every
// program has the ARENA map among its maps.
func checkArenaPrograms(t *testing.T, obj *BpfObject, f arenaFixture, place arenaPlacement) {
	t.Helper()

	arenaInfo, err := sys.MapInfoByFD(BpfMapFD(obj.arenaMap))
	mustSucceed(t, "arena map info", err)
	delta := obj.arenaDataOff - fixtureArenaDataOff(t, f)
	for _, want := range f.Programs {
		p := findProgram(t, obj, want.Name)
		wantInsns := shiftArenaLoads(mustDecodeHex(t, want.Insns), 0, delta)
		if got := normalizeMapFDs(obj, BpfProgramInsns(p)); !bytes.Equal(got, wantInsns) {
			t.Errorf("%s:\n got %x\nwant %x", want.Name, got, wantInsns)
		}

		info, err := sys.ProgInfoByFD(BpfProgramFD(p))
		mustSucceed(t, want.Name+" info", err)
		if !featFdArrayCnt.supported() {
			t.Logf("%s: kernel has no fd_array_cnt, %d maps", want.Name, info.NrMapIDs)
			continue
		}
		if info.NrMapIDs != want.NrMapIDs || !slices.Contains(info.MapIDs, arenaInfo.ID) {
			t.Errorf("%s: maps %v, want %d with the arena's %d", want.Name, info.MapIDs, want.NrMapIDs, arenaInfo.ID)
		}
	}
}

// runArenaPrograms attaches every program of obj and calls getppid once.
func runArenaPrograms(t *testing.T, obj *BpfObject) {
	t.Helper()

	var links []*BpfLink
	for p := BpfObjectNextProgram(obj, nil); p != nil; p = BpfObjectNextProgram(obj, p) {
		link, err := BpfProgramAttach(p)
		mustSucceed(t, "attach "+BpfProgramName(p), err)
		links = append(links, link)
	}
	unix.Getppid()
	for _, link := range links {
		destroyLink(t, link)
	}
}

// bssValue reads obj's .bss map value.
func bssValue(t *testing.T, obj *BpfObject) []byte {
	t.Helper()

	bss := BpfObjectFindMapByName(obj, ".bss")
	value := make([]byte, BpfMapValueSize(bss))
	mustSucceed(t, "lookup .bss", BpfMapLookupElem(bss, make([]byte, BpfMapKeySize(bss)), value, 0))
	return value
}

// TestArenaNamedLoad loads arena_named.bpf.o, whose ARENA map has no
// globals: as with libbpf the load maps the arena, and the initial value is
// then empty but not nil.
func TestArenaNamedLoad(t *testing.T) {
	skipWithoutArena(t)
	f := readArenaFixture(t)
	obj := openProg(t, f.Named.Object)
	m := findArenaMap(t, obj)
	if err := BpfObjectLoad(obj); int32(errnoOf(err)) != f.Named.LoadErrno {
		skipIfNotPermitted(t, err)
		t.Fatalf("load = %v, want errno %d", err, f.Named.LoadErrno)
	}
	got := BpfMapInitialValue(m)
	if f.Named.InitialValue == nil || got == nil || fmt.Sprintf("%x", got) != *f.Named.InitialValue {
		t.Errorf("initial value after the load = %#v, want %v", got, describeInitialValue(f.Named.InitialValue))
	}
	if len(m.mmaped) != arenaMmapSize(m) {
		t.Errorf("arena mapping of %d bytes, want %d", len(m.mmaped), arenaMmapSize(m))
	}
}

// TestArenaFailedLoadKeepsMapping makes the load fail after it mapped the
// arena: count_runs, given no program type, fails its load with EINVAL
// once the maps exist. As with libbpf the arena stays mapped with the
// globals in it until the close, its pointer already an address, and the
// initial value is still the arena's memory: the fixture's bytes, the
// pointer aside, or the untouched start of the arena when the globals went
// to the other end.
func TestArenaFailedLoadKeepsMapping(t *testing.T) {
	skipWithoutArena(t)
	f := readArenaFixture(t)
	obj, m, image := openArenaForLoad(t)
	ptrs := slices.Clone(m.arenaPtrs)
	mustSucceed(t, "untype count_runs", BpfProgramSetType(findProgram(t, obj, "count_runs"), BPF_PROG_TYPE_UNSPEC))
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	checkProgramError(t, err, "bpf_object__load", unix.Errno(f.FailedLoad.LoadErrno))

	want := mustDecodeHex(t, f.FailedLoad.InitialValue)
	if obj.arenaDataOff != fixtureArenaDataOff(t, f) {
		want = make([]byte, len(want))
	}
	if got := BpfMapInitialValue(m); !bytes.Equal(maskArenaPtrs(got, ptrs), maskArenaPtrs(want, ptrs)) {
		t.Errorf("initial value after the failed load = %x, want %x", got, want)
	}

	if len(m.mmaped) != arenaMmapSize(m) || BpfMapFD(m) != -1 {
		t.Fatalf("after the failed load: mapping of %d bytes, descriptor %d", len(m.mmaped), BpfMapFD(m))
	}
	if got := m.mmaped[obj.arenaDataOff : obj.arenaDataOff+len(image)]; !bytes.Equal(maskArenaPtrs(got, ptrs), maskArenaPtrs(image, ptrs)) {
		t.Errorf("arena after the failed load = %x, want the image", got)
	}
	checkArenaPtrs(t, "after the failed load", m, ptrs, image, obj.arenaDataOff)
	if got := BpfMapInitialValue(m); &got[0] != &m.mmaped[0] {
		t.Errorf("initial value after the failed load is not the arena's start")
	}
	BpfObjectClose(obj)
	if m.mmaped != nil || BpfMapInitialValue(m) != nil {
		t.Error("the arena is still mapped after close")
	}
}
