// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// What the live-data oracle scenario writes through the .data and .bss
// mappings, and the u64 slots of struct live_bss in live_data.bpf.c.
const (
	liveDataValue = 0x4444444444444444
	liveBssValue  = 0x5555555555555555

	liveBssTgidSlot  = 0
	liveBssValueSlot = 1
	liveBssRunsSlot  = 2
)

// liveSlot reads or writes the u64 at slot of a map value.
func liveSlot(value []byte, slot int) []byte {
	return value[slot*8 : (slot+1)*8]
}

// runReadGlobals writes the fixture's .data and .bss values through the
// slices BpfMapInitialValue returns for the loaded obj and runs
// read_globals, as runProgram describes.
func runReadGlobals(t *testing.T, obj *BpfObject) (seen [5]uint64, dataLookup, runs uint64) {
	t.Helper()

	data := BpfMapInitialValue(globalDataMap(t, obj, ".data"))
	bss := BpfMapInitialValue(globalDataMap(t, obj, ".bss"))
	binary.NativeEndian.PutUint64(data, liveDataValue)
	binary.NativeEndian.PutUint64(liveSlot(bss, liveBssValueSlot), liveBssValue)
	return runProgram(t, obj)
}

// runProgram writes this process's tgid through the .bss slice
// BpfMapInitialValue returns for the loaded obj, attaches read_globals,
// calls getppid once and returns what the program recorded in seen, the
// .data element as a lookup returns it, and the run count the program
// wrote into the mapped .bss.
func runProgram(t *testing.T, obj *BpfObject) (seen [5]uint64, dataLookup, runs uint64) {
	t.Helper()

	bss := BpfMapInitialValue(globalDataMap(t, obj, ".bss"))
	binary.NativeEndian.PutUint64(liveSlot(bss, liveBssTgidSlot), uint64(os.Getpid()))

	link, err := BpfProgramAttach(BpfObjectFindProgramByName(obj, "read_globals"))
	mustSucceed(t, "attach read_globals", err)
	unix.Getppid()
	BpfLinkDestroy(link)

	seenMap := BpfObjectFindMapByName(obj, "seen")
	for i := range seen {
		value := make([]byte, 8)
		mustSucceed(t, "read seen", BpfMapLookupElem(seenMap, binary.NativeEndian.AppendUint32(nil, uint32(i)), value, 0))
		seen[i] = binary.NativeEndian.Uint64(value)
	}
	dataLookup = binary.NativeEndian.Uint64(lookupGlobal(t, globalDataMap(t, obj, ".data")))
	return seen, dataLookup, binary.NativeEndian.Uint64(liveSlot(bss, liveBssRunsSlot))
}

// TestLiveDataLoadOracle loads live_data.bpf.o and compares it with libbpf.
// After the load BpfMapInitialValue returns the kernel maps' memory: the
// .data, .bss, .rodata and .kconfig maps are mapped shared, .data and .bss
// writable and .rodata and .kconfig read-only, so a write into their memory
// is EFAULT, and .data.static, which is not mmapable, has no initial value.
// Every set is EBUSY, for .rodata and .kconfig as for the writable maps.
// New .data and .bss values and this process's tgid, written through the
// slices, reach read_globals without an update call: it records them with
// the .rodata, .kconfig and .data.static values, a lookup returns the new
// .data value, and the run count the program writes shows in the mapped
// .bss. The close unmaps every map.
func TestLiveDataLoadOracle(t *testing.T) {
	f := readLiveFixture(t)
	baseline := bpfMapMappings(t)
	obj := openLive(t, f)
	loadOrSkip(t, obj)

	got := liveLoad{
		Maps:      liveValues(t, obj, true),
		Mappings:  newMappingPerms(t, baseline),
		SetErrnos: liveSetErrnos(obj),
	}
	got.Seen, got.DataLookup, got.Runs = runReadGlobals(t, obj)
	compareOracle(t, "load", got, f.Load)

	maps := objectMaps(obj)
	BpfObjectClose(obj)
	compareOracle(t, "mappings after the close", newMappingPerms(t, baseline), f.ClosedMappings)
	for _, m := range maps {
		if m.mmaped != nil || BpfMapInitialValue(m) != nil {
			t.Errorf("%s: still mapped after the close", BpfMapName(m))
		}
	}
}

// TestLiveDataPreloadSlice checks what differs from libbpf, which maps the
// kernel map over the open's buffer at the same address: here the slice
// BpfMapInitialValue returns after the load is another one, and the slice
// from before the load stays the object's buffer. Writing into the old
// .data slice changes neither the kernel map nor what read_globals reads,
// and writing into the new one changes both. The new slice ends at the
// value, so an append cannot reach the rest of the mapping. The old
// .data.static slice keeps its bytes, while the map has no initial value
// from then on.
func TestLiveDataPreloadSlice(t *testing.T) {
	f := readLiveFixture(t)
	obj := openLive(t, f)
	data := globalDataMap(t, obj, ".data")
	static := globalDataMap(t, obj, ".data.static")
	preData, preStatic := BpfMapInitialValue(data), BpfMapInitialValue(static)
	image := bytes.Clone(preData)
	loadOrSkip(t, obj)

	postData := BpfMapInitialValue(data)
	if len(postData) != len(preData) || &postData[0] == &preData[0] {
		t.Fatal("the .data slice after the load is the one from before")
	}
	if got := BpfMapInitialValue(data); &got[0] != &postData[0] {
		t.Error("two calls after the load return different slices")
	}
	if BpfMapInitialValue(static) != nil || !bytes.Equal(preStatic, liveOpenImage(t, f, BpfMapName(static))) {
		t.Errorf(".data.static after the load: %x, old slice %x", BpfMapInitialValue(static), preStatic)
	}

	stale := binary.NativeEndian.AppendUint64(nil, 0x6666666666666666)
	copy(preData, stale)
	if got := lookupGlobal(t, data); !bytes.Equal(got, image) {
		t.Errorf(".data after a write into the old slice = %x, want %x", got, image)
	}
	seen, _, _ := runProgram(t, obj)
	if want := binary.NativeEndian.Uint64(image); seen[0] != want {
		t.Errorf("read_globals read %#x after a write into the old slice, want the image's %#x", seen[0], want)
	}

	seen, dataLookup, _ := runReadGlobals(t, obj)
	if seen[0] != liveDataValue || dataLookup != liveDataValue {
		t.Errorf("read_globals read %#x and the lookup %#x, want the new %#x", seen[0], dataLookup, uint64(liveDataValue))
	}
	if !bytes.Equal(preData, stale) {
		t.Errorf("old .data slice = %x, want the %x written into it", preData, stale)
	}
	if got := BpfMapInitialValue(data); cap(got) != len(got) {
		t.Errorf(".data slice after the load has capacity %d past its %d bytes", cap(got), len(got))
	}
}

// TestLiveDataFailedLoadOracle makes the load fail after it mapped the maps:
// read_globals, given no program type, fails its load with EINVAL. As with
// libbpf every map keeps its mapping and initial value, and the kernel maps
// stay alive behind the mappings although the load closed their
// descriptors; the close releases them.
func TestLiveDataFailedLoadOracle(t *testing.T) {
	f := readLiveFixture(t)
	baseline := bpfMapMappings(t)
	obj := openLive(t, f)
	mustSucceed(t, "untype read_globals", BpfProgramSetType(findProgram(t, obj, "read_globals"), BPF_PROG_TYPE_UNSPEC))
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	checkProgramError(t, err, "bpf_object__load", unix.Errno(f.Failed.LoadErrno))

	got := liveFailed{
		LoadErrno: int32(errnoOf(err)),
		Maps:      liveValues(t, obj, false),
		Mappings:  newMappingPerms(t, baseline),
	}
	for _, m := range objectMaps(obj) {
		if fd := BpfMapFD(m); fd != -1 {
			t.Errorf("%s: descriptor %d after the failed load, want -1", BpfMapName(m), fd)
		}
	}
	BpfObjectClose(obj)
	got.ClosedMappings = newMappingPerms(t, baseline)
	compareOracle(t, "failed load", got, f.Failed)
}
