// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// liveDataObject is the fixture whose internal maps the load maps into the
// process.
const liveDataObject = "live_data.bpf.o"

// liveFixture is live-data.json, which the live-data oracle scenario
// writes: the open of live_data.bpf.o, its load and a run of read_globals
// after writes through the mapped maps, the mappings left after the close,
// and a load that fails once the maps are mapped.
type liveFixture struct {
	Object         string     `json:"object"`
	Kconfig        string     `json:"kconfig"`
	Open           liveOpen   `json:"open"`
	Load           liveLoad   `json:"load"`
	ClosedMappings []string   `json:"closed_mappings"`
	Failed         liveFailed `json:"failed"`
}

// liveOpenMap is a map after the open, with its initial value in hex, or
// empty when BpfMapInitialValue returns nil.
type liveOpenMap struct {
	Name         string `json:"name"`
	Type         uint32 `json:"type"`
	MapFlags     uint32 `json:"map_flags"`
	ValueSize    uint32 `json:"value_size"`
	Internal     bool   `json:"internal"`
	InitialValue string `json:"initial_value"`
}

// liveOpen is the open of live_data.bpf.o: its maps, the errno of setting
// each map's initial value to the bytes it has, and of a .data value one
// byte too long.
type liveOpen struct {
	Maps         []liveOpenMap `json:"maps"`
	SetErrnos    []int32       `json:"set_errnos"`
	BadSizeErrno int32         `json:"bad_size_errno"`
}

// liveValue is a map's initial value in hex and, when it has one, the
// errno of writing its memory: 0 or EFAULT.
type liveValue struct {
	Name         string `json:"name"`
	InitialValue string `json:"initial_value"`
	WriteErrno   *int32 `json:"write_errno"`
}

// liveLoad is the load of live_data.bpf.o: each map's initial value, the
// permissions of the mappings of BPF maps the load made, the errno of
// setting each map's initial value, and what read_globals read after the
// writes through the mappings, the .data element a lookup returns and the
// run count the program wrote into the mapped .bss.
type liveLoad struct {
	LoadErrno  int32       `json:"load_errno"`
	Maps       []liveValue `json:"maps"`
	Mappings   []string    `json:"mappings"`
	SetErrnos  []int32     `json:"set_errnos"`
	Seen       [5]uint64   `json:"seen"`
	DataLookup uint64      `json:"data_lookup"`
	Runs       uint64      `json:"runs"`
}

// liveFailed is a load of live_data.bpf.o that fails after the maps are
// mapped, with the initial values and mappings it leaves and the mappings
// after the close.
type liveFailed struct {
	LoadErrno      int32       `json:"load_errno"`
	Maps           []liveValue `json:"maps"`
	Mappings       []string    `json:"mappings"`
	ClosedMappings []string    `json:"closed_mappings"`
}

func readLiveFixture(t *testing.T) liveFixture {
	t.Helper()

	var f liveFixture
	readOracleJSON(t, "live-data.json", &f)
	if f.Object != liveDataObject || f.Kconfig == "" || len(f.Open.Maps) == 0 {
		t.Fatalf("fixture has object %q, kconfig %q and %d maps", f.Object, f.Kconfig, len(f.Open.Maps))
	}
	return f
}

// liveOpenImage returns the initial value libbpf gave the map name after
// the open.
func liveOpenImage(t *testing.T, f liveFixture, name string) []byte {
	t.Helper()

	for _, m := range f.Open.Maps {
		if m.Name == name {
			return mustDecodeHex(t, m.InitialValue)
		}
	}
	t.Fatalf("fixture has no map %s", name)
	return nil
}

// sameSlice reports whether a and b are both nil or start at the same byte.
func sameSlice(a, b []byte) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return &a[0] == &b[0]
}

// openLive opens live_data.bpf.o with the fixture's kconfig text.
func openLive(t *testing.T, f liveFixture) *BpfObject {
	t.Helper()

	return openProgOpts(t, liveDataObject, &BpfObjectOpenOpts{Kconfig: &f.Kconfig})
}

// hexOrEmpty is data in hex, or empty for nil, as the oracle leaves out a
// NULL initial value.
func hexOrEmpty(data []byte) string {
	if data == nil {
		return ""
	}
	return hex.EncodeToString(data)
}

// liveOpenMaps records each map of obj after the open.
func liveOpenMaps(obj *BpfObject) []liveOpenMap {
	var maps []liveOpenMap
	for _, m := range objectMaps(obj) {
		maps = append(maps, liveOpenMap{
			Name:         BpfMapName(m),
			Type:         uint32(BpfMapTypeOf(m)),
			MapFlags:     BpfMapMapFlags(m),
			ValueSize:    BpfMapValueSize(m),
			Internal:     BpfMapIsInternal(m),
			InitialValue: hexOrEmpty(BpfMapInitialValue(m)),
		})
	}
	return maps
}

// liveSetErrnos returns the errno of setting each map's initial value to a
// copy of the bytes it has, or to zeroes when it has none, so a set that
// succeeds changes nothing.
func liveSetErrnos(obj *BpfObject) []int32 {
	var errnos []int32
	for _, m := range objectMaps(obj) {
		value := make([]byte, BpfMapValueSize(m))
		copy(value, BpfMapInitialValue(m))
		errnos = append(errnos, int32(errnoOf(BpfMapSetInitialValue(m, value))))
	}
	return errnos
}

// writeErrno copies data into a pipe and reads it back into data, which
// leaves the bytes unchanged, and returns the read's errno: 0 when the
// memory is writable and EFAULT when it is read-only. The kernel does the
// write, so read-only memory fails the call instead of faulting the test.
func writeErrno(t *testing.T, data []byte) int32 {
	t.Helper()

	var fds [2]int
	mustSucceed(t, "pipe", unix.Pipe2(fds[:], unix.O_CLOEXEC))
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	if _, err := unix.Write(fds[1], bytes.Clone(data)); err != nil {
		t.Fatalf("write to the pipe: %v", err)
	}
	_, err := unix.Read(fds[0], data)
	return int32(errnoOf(err))
}

// liveValues records each map's initial value and, when it has one, the
// errno of writing it when withWrite is set.
func liveValues(t *testing.T, obj *BpfObject, withWrite bool) []liveValue {
	t.Helper()

	var values []liveValue
	for _, m := range objectMaps(obj) {
		data := BpfMapInitialValue(m)
		v := liveValue{Name: BpfMapName(m), InitialValue: hexOrEmpty(data)}
		if withWrite && data != nil {
			errno := writeErrno(t, data)
			v.WriteErrno = &errno
		}
		values = append(values, v)
	}
	return values
}

// bpfMapMappings returns the permissions of every mapping of a BPF map in
// this process, by address range, from /proc/self/maps.
func bpfMapMappings(t *testing.T) map[string]string {
	t.Helper()

	data, err := os.ReadFile("/proc/self/maps")
	mustSucceed(t, "read /proc/self/maps", err)
	mappings := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[5] == "anon_inode:bpf-map" {
			mappings[fields[0]] = fields[1]
		}
	}
	return mappings
}

// newMappingPerms returns the sorted permissions of the mappings of BPF
// maps the process has now and did not have in baseline.
func newMappingPerms(t *testing.T, baseline map[string]string) []string {
	t.Helper()

	perms := []string{}
	for addrs, p := range bpfMapMappings(t) {
		if _, ok := baseline[addrs]; !ok {
			perms = append(perms, p)
		}
	}
	slices.Sort(perms)
	return perms
}

// TestLiveDataOpenOracle compares the open of live_data.bpf.o with libbpf:
// the internal maps of .data, .bss and .rodata are created with
// BPF_F_MMAPABLE, since each has a global variable, and so is the .kconfig
// map, while .data.static, whose only variable is static, is not; .rodata
// and .kconfig are read-only for programs. Every internal map's initial
// value is its section image, zeroes for .bss and .kconfig, which the load
// resolves. Setting the initial value succeeds for the data maps, .rodata
// among them, and is EINVAL for the .kconfig map, the .maps map and a
// value of the wrong size. The open maps nothing.
func TestLiveDataOpenOracle(t *testing.T) {
	f := readLiveFixture(t)
	baseline := bpfMapMappings(t)
	obj := openLive(t, f)

	got := liveOpen{Maps: liveOpenMaps(obj), SetErrnos: liveSetErrnos(obj)}
	data := globalDataMap(t, obj, ".data")
	got.BadSizeErrno = int32(errnoOf(BpfMapSetInitialValue(data, make([]byte, BpfMapValueSize(data)+1))))
	compareOracle(t, "open", got, f.Open)
	if perms := newMappingPerms(t, baseline); len(perms) != 0 {
		t.Errorf("the open mapped %v", perms)
	}
}

// TestLiveDataFailedLoadBeforeMaps fails the load of live_data.bpf.o while
// it resolves the .kconfig externs, before any bpf() call, so it needs no
// privileges. The maps were never created, so each initial value is still
// the object's buffer that the open returned, nothing is mapped, and a set
// is EBUSY, as it is after any load.
func TestLiveDataFailedLoadBeforeMaps(t *testing.T) {
	baseline := bpfMapMappings(t)
	kconfig := "CONFIG_GOBPFGO_LIVE=gobpfgo\n"
	obj := openProgOpts(t, liveDataObject, &BpfObjectOpenOpts{Kconfig: &kconfig})
	before := make(map[*BpfMap][]byte)
	for _, m := range objectMaps(obj) {
		before[m] = BpfMapInitialValue(m)
	}

	if err := BpfObjectLoad(obj); err == nil || !strings.Contains(err.Error(), "isn't a valid integer") {
		t.Fatalf("load: %v, want the CONFIG_GOBPFGO_LIVE parse error", err)
	}
	for m, want := range before {
		got := BpfMapInitialValue(m)
		if !sameSlice(got, want) {
			t.Errorf("%s: initial value after the failed load is not the open's buffer", BpfMapName(m))
		}
		if got != nil {
			checkMapOpError(t, BpfMapName(m)+" set", BpfMapSetInitialValue(m, bytes.Clone(got)),
				"bpf_map__set_initial_value", unix.EBUSY)
		}
	}
	if perms := newMappingPerms(t, baseline); len(perms) != 0 {
		t.Errorf("the failed load mapped %v", perms)
	}
}

// TestArrayMapMmapSize checks the size of an array map's memory: each value
// rounded up to 8 bytes and the whole to pages.
func TestArrayMapMmapSize(t *testing.T) {
	page := os.Getpagesize()
	for _, tc := range []struct {
		valueSize, maxEntries uint32
		want                  int
	}{
		{0, 1, 0},
		{1, 1, page},
		{8, 1, page},
		{uint32(page), 1, page},
		{uint32(page) + 1, 1, 2 * page},
		{3, 2, page},
		{uint32(page) - 4, 2, 2 * page},
	} {
		if got := arrayMapMmapSize(tc.valueSize, tc.maxEntries); got != tc.want {
			t.Errorf("arrayMapMmapSize(%d, %d) = %d, want %d", tc.valueSize, tc.maxEntries, got, tc.want)
		}
	}
}

// TestBpfMapInitialValueMappedSize checks the slice of a mapped map: it is
// the value size long and ends there, and it is cut to the mapping when
// BpfMapReuseFD gave the map a larger value after the load.
func TestBpfMapInitialValueMappedSize(t *testing.T) {
	page := os.Getpagesize()
	for _, tc := range []struct {
		valueSize uint32
		want      int
	}{
		{8, 8},
		{uint32(page), page},
		{uint32(2 * page), page},
	} {
		m := &BpfMap{libbpfType: libbpfMapData, valueSize: tc.valueSize, mmaped: make([]byte, page)}
		if got := BpfMapInitialValue(m); len(got) != tc.want || cap(got) != tc.want {
			t.Errorf("value size %d: slice of length %d and capacity %d, want %d", tc.valueSize, len(got), cap(got), tc.want)
		}
	}
}

// TestMmapInternalMapWithoutKernelMap covers the internal maps the load
// does not map from the kernel: a per-CPU data map gets a read-only copy
// of its initial value, which BpfMapInitialValue returns in place of the
// object's buffer and unmapMaps releases, and a map without
// BPF_F_MMAPABLE has no initial value afterwards, though its buffer is
// kept for the copies of maps with function pointers.
func TestMmapInternalMapWithoutKernelMap(t *testing.T) {
	image := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}

	percpu := &BpfMap{name: ".percpu", libbpfType: libbpfMapPercpu, valueSize: uint32(len(image)), maxEntries: 1,
		initialValue: bytes.Clone(image)}
	mustSucceed(t, "map the per-CPU map", mmapInternalMap(percpu))
	got := BpfMapInitialValue(percpu)
	if !bytes.Equal(got, image) || &got[0] == &percpu.initialValue[0] {
		t.Errorf("per-CPU initial value = %x, want a copy of %x", got, image)
	}
	if len(percpu.mmaped) != os.Getpagesize() {
		t.Errorf("per-CPU copy of %d bytes, want a page", len(percpu.mmaped))
	}
	if errno := writeErrno(t, got); errno != int32(unix.EFAULT) {
		t.Errorf("write to the per-CPU copy: errno %d, want EFAULT", errno)
	}
	unmapMaps([]*BpfMap{percpu})
	if percpu.mmaped != nil || !bytes.Equal(BpfMapInitialValue(percpu), image) {
		t.Errorf("after unmapMaps: mapping %v, initial value %x", percpu.mmaped != nil, BpfMapInitialValue(percpu))
	}

	static := &BpfMap{name: ".data.static", libbpfType: libbpfMapData, valueSize: uint32(len(image)), maxEntries: 1,
		initialValue: bytes.Clone(image)}
	mustSucceed(t, "map the static map", mmapInternalMap(static))
	if got := BpfMapInitialValue(static); got != nil || static.mmaped != nil {
		t.Errorf("static initial value = %x, mapping %v, want none", got, static.mmaped != nil)
	}
	if !bytes.Equal(static.initialValue, image) {
		t.Errorf("static buffer = %x, want %x kept", static.initialValue, image)
	}
}
