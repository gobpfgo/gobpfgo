// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// mapCallsObject is the fixture of the map-calls scenario: an array and a
// ring buffer to resize, and a .rodata variable that xdp_rodata reads and
// xdp_plain and the MANUAL xdp_manual do not.
const mapCallsObject = "map_calls.bpf.o"

// mcOracle is what the map-calls scenario prints.
type mcOracle struct {
	Kernel              string       `json:"kernel"`
	MaxEntries          mcMaxEntries `json:"max_entries"`
	Reuse               mcReuse      `json:"reuse"`
	Autoattach          mcAutoattach `json:"autoattach"`
	AutoattachStructOps mcAutoattach `json:"autoattach_struct_ops"`
	Bind                mcBind       `json:"bind"`
	BindRefused         mcBind       `json:"bind_refused"`
}

// mcMaxEntries is the size case: the sizes after the open, the sets before
// the prepare, the sets after it, the sizes the kernel created and a set
// after the load.
type mcMaxEntries struct {
	Object          string            `json:"object"`
	PageSize        int               `json:"page_size"`
	Open            map[string]uint32 `json:"open"`
	Sets            []mcSet           `json:"sets"`
	PrepareErrno    int32             `json:"prepare_errno"`
	PreparedArray   mcSet             `json:"prepared_array"`
	PreparedRingbuf mcSet             `json:"prepared_ringbuf"`
	Kernel          map[string]uint32 `json:"kernel"`
	LoadErrno       int32             `json:"load_errno"`
	LoadedArray     mcSet             `json:"loaded_array"`
}

// mcSet is one BpfMapSetMaxEntries: the map's name, the value, the errno
// and the max_entries it left.
type mcSet struct {
	Map        string `json:"map"`
	Value      uint32 `json:"value"`
	Errno      int32  `json:"errno"`
	MaxEntries uint32 `json:"max_entries"`
}

// mcReuse is the set after BpfMapReuseFD gave counts an array of
// mcReuseEntries entries, with the name and size the reuse took.
type mcReuse struct {
	ReuseErrno int32  `json:"reuse_errno"`
	Name       string `json:"name"`
	MaxEntries uint32 `json:"max_entries"`
	Set        mcSet  `json:"set"`
}

// mcAutoattach is the autoattach flag of every map of an object after the
// open, the errno of turning it off and the flag after that.
type mcAutoattach struct {
	Object string            `json:"object"`
	Maps   []mcAutoattachMap `json:"maps"`
}

// mcAutoattachMap is one map's name, its autoattach flag after the open,
// the errno of turning it off and the flag after that.
type mcAutoattachMap struct {
	Name       string `json:"name"`
	Autoattach bool   `json:"autoattach"`
	SetErrno   int32  `json:"set_errno"`
	AfterSet   bool   `json:"after_set"`
}

// mcBind is a load of map_calls.bpf.o and a load of xdp_manual after it:
// the errnos, the first warning each printed and the kernel names of the
// maps the kernel lists for each program. For the refused binds the
// .rodata map is not created and xdp_rodata not loaded, with the errnos of
// those two setters.
type mcBind struct {
	AutocreateErrno   int32    `json:"autocreate_errno"`
	AutoloadErrno     int32    `json:"autoload_errno"`
	LoadErrno         int32    `json:"load_errno"`
	LoadWarning       string   `json:"load_warning"`
	XdpRodata         []string `json:"xdp_rodata"`
	XdpPlain          []string `json:"xdp_plain"`
	ManualLoadErrno   int32    `json:"manual_load_errno"`
	ManualLoadWarning string   `json:"manual_load_warning"`
	XdpManual         []string `json:"xdp_manual"`
}

// readMapCallsOracle reads map-calls.json.
func readMapCallsOracle(t *testing.T) mcOracle {
	t.Helper()

	var f mcOracle
	readOracleJSON(t, "map-calls.json", &f)
	if f.MaxEntries.Object != mapCallsObject {
		t.Fatalf("fixture has no max_entries case for %s", mapCallsObject)
	}
	return f
}

// skipOtherPageSize skips a test whose ring buffer sizes the oracle
// rounded for pages of pageSize bytes on a machine with other pages.
func skipOtherPageSize(t *testing.T, pageSize int) {
	t.Helper()

	if os.Getpagesize() != pageSize {
		t.Skipf("the fixture rounds ring buffer sizes for %d-byte pages, this machine has %d", pageSize, os.Getpagesize())
	}
}

// mcSetOf sets the max_entries of m to value and records it as set_json
// prints it.
func mcSetOf(m *BpfMap, value uint32) mcSet {
	err := BpfMapSetMaxEntries(m, value)
	return mcSet{Map: BpfMapName(m), Value: value, Errno: errno32(err), MaxEntries: BpfMapMaxEntries(m)}
}

// mcMaxEntriesOf returns each map of obj by name with its max_entries.
func mcMaxEntriesOf(obj *BpfObject) map[string]uint32 {
	sizes := make(map[string]uint32)
	for _, m := range obj.maps {
		sizes[BpfMapName(m)] = BpfMapMaxEntries(m)
	}
	return sizes
}

// mcOpenSets opens map_calls.bpf.o, records the sizes after the open and
// runs the sets of the size case with the oracle's values, which the
// object's state allows before the prepare.
func mcOpenSets(t *testing.T, want mcMaxEntries) (*BpfObject, mcMaxEntries) {
	t.Helper()

	obj := openProg(t, mapCallsObject)
	got := mcMaxEntries{Object: mapCallsObject, PageSize: os.Getpagesize(), Open: mcMaxEntriesOf(obj)}
	for _, set := range want.Sets {
		got.Sets = append(got.Sets, mcSetOf(BpfObjectFindMapByName(obj, set.Map), set.Value))
	}
	return obj, got
}

// TestMapCallsOracleOpenSets runs the sets of the size case, which need no
// privileges: an array, and ring buffer sizes that BpfMapSetMaxEntries
// keeps or rounds up to a power-of-2 multiple of the page size, 0 kept and
// a size no such multiple in 32 bits holds kept as well. It compares the
// sizes after the open and every set with libbpf's.
func TestMapCallsOracleOpenSets(t *testing.T) {
	want := readMapCallsOracle(t).MaxEntries
	skipOtherPageSize(t, want.PageSize)

	_, got := mcOpenSets(t, want)
	compareOracle(t, "open", got.Open, want.Open)
	compareOracle(t, "sets", got.Sets, want.Sets)
}

// TestBpfMapSetMaxEntriesRefusals checks the refusals libbpf does not reach,
// because it dereferences the map: EINVAL for a nil map and a map of a
// closed object; and EBUSY once the object is prepared or loaded, set
// without privileges, as map_is_created reads only the state, with the
// size left as it was.
func TestBpfMapSetMaxEntriesRefusals(t *testing.T) {
	if err := BpfMapSetMaxEntries(nil, 1); !errors.Is(err, unix.EINVAL) {
		t.Errorf("nil map: %v, want EINVAL", err)
	}

	obj := openProg(t, mapCallsObject)
	counts := BpfObjectFindMapByName(obj, "counts")
	for _, state := range []objState{objPrepared, objLoaded} {
		obj.state = state
		if err := BpfMapSetMaxEntries(counts, 16); !errors.Is(err, unix.EBUSY) {
			t.Errorf("state %d: %v, want EBUSY", state, err)
		}
		if got := BpfMapMaxEntries(counts); got != 4 {
			t.Errorf("state %d: max_entries %d after the refused set, want 4", state, got)
		}
	}
	obj.state = objOpen

	BpfObjectClose(obj)
	if err := BpfMapSetMaxEntries(counts, 16); !errors.Is(err, unix.EINVAL) {
		t.Errorf("closed object: %v, want EINVAL", err)
	}
}

// TestBpfMapSetMaxEntriesRingbufTypes requires the rounding for the user
// ring buffer as for the ring buffer, and none for an array of the same
// size, on ringbuf_size.bpf.o's maps.
func TestBpfMapSetMaxEntriesRingbufTypes(t *testing.T) {
	page := uint32(os.Getpagesize())
	obj := openProg(t, "ringbuf_size.bpf.o")
	for _, m := range obj.maps {
		want := page + 1
		if mapIsRingbuf(m.mapType) {
			want = 2 * page
		}
		mustSucceed(t, BpfMapName(m), BpfMapSetMaxEntries(m, page+1))
		if got := BpfMapMaxEntries(m); got != want {
			t.Errorf("%s (type %d): max_entries %d after setting %d, want %d", BpfMapName(m), m.mapType, got, page+1, want)
		}
	}
}

// TestBpfMapSetMaxEntriesPerfEventArray sets a perf event array to 0 and
// requires the load's default, an entry per possible CPU, as for one
// declared without entries.
func TestBpfMapSetMaxEntriesPerfEventArray(t *testing.T) {
	obj := openProg(t, "perfbuf.bpf.o")
	var perf *BpfMap
	for _, m := range obj.maps {
		if m.mapType == BPF_MAP_TYPE_PERF_EVENT_ARRAY {
			perf = m
		}
	}
	if perf == nil {
		t.Fatal("perfbuf.bpf.o has no perf event array")
	}

	mustSucceed(t, "set 0", BpfMapSetMaxEntries(perf, 0))
	mustSucceed(t, "default", mapSetDefMaxEntries(perf))
	if got, want := int(BpfMapMaxEntries(perf)), libbpfNumPossibleCPUs(); got != want {
		t.Errorf("max_entries %d, want the %d possible CPUs", got, want)
	}
}

// mcAutoattachOf records the autoattach flag of every map of the object
// name, the errno of turning it off and the flag after, as autoattach_json
// prints them.
func mcAutoattachOf(t *testing.T, name string) mcAutoattach {
	t.Helper()

	obj := openProg(t, name)
	got := mcAutoattach{Object: name}
	for _, m := range obj.maps {
		got.Maps = append(got.Maps, mcAutoattachMap{
			Name:       BpfMapName(m),
			Autoattach: BpfMapAutoattach(m),
			SetErrno:   errno32(BpfMapSetAutoattach(m, false)),
			AfterSet:   BpfMapAutoattach(m),
		})
	}
	return got
}

// TestMapCallsOracleAutoattach compares the autoattach flag and its setter
// with libbpf's on every map of map_calls.bpf.o and struct_ops.bpf.o: only
// the struct_ops maps are marked after the open, the '?' section's
// included, and only they take the setter; the others, the .bss of
// struct_ops.bpf.o among them, are EINVAL.
func TestMapCallsOracleAutoattach(t *testing.T) {
	f := readMapCallsOracle(t)

	compareOracle(t, "autoattach", mcAutoattachOf(t, f.Autoattach.Object), f.Autoattach)
	compareOracle(t, "autoattach_struct_ops", mcAutoattachOf(t, f.AutoattachStructOps.Object), f.AutoattachStructOps)
}

// TestBpfMapAutoattachStates checks what libbpf does not reach and the
// states it does not check: a nil map reports false and its set is EINVAL,
// a struct_ops map takes the setter after the prepare and the load, set
// without privileges, and a map of a closed object is EINVAL.
func TestBpfMapAutoattachStates(t *testing.T) {
	if BpfMapAutoattach(nil) {
		t.Error("nil map reports autoattach")
	}
	if err := BpfMapSetAutoattach(nil, true); !errors.Is(err, unix.EINVAL) {
		t.Errorf("nil map: %v, want EINVAL", err)
	}

	obj := openProg(t, "struct_ops.bpf.o")
	cc := BpfObjectFindMapByName(obj, "gobpfgo_cc")
	for _, state := range []objState{objPrepared, objLoaded} {
		obj.state = state
		mustSucceed(t, "set off", BpfMapSetAutoattach(cc, false))
		mustSucceed(t, "set on", BpfMapSetAutoattach(cc, true))
		if !BpfMapAutoattach(cc) {
			t.Errorf("state %d: autoattach off after setting it on", state)
		}
	}
	obj.state = objOpen

	BpfObjectClose(obj)
	if err := BpfMapSetAutoattach(cc, false); !errors.Is(err, unix.EINVAL) {
		t.Errorf("closed object: %v, want EINVAL", err)
	}
}
