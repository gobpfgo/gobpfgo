// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// The fixtures of the map attribute tests: map_pin.bpf.o pins pinned by
// name, map_pin_mismatch.bpf.o has a pinned of another size, and
// map_attrs.bpf.o has maps with a NUMA node and map_extra.
const (
	mapPinObject      = "map_pin.bpf.o"
	mapMismatchObject = "map_pin_mismatch.bpf.o"
	mapAttrsObject    = "map_attrs.bpf.o"
)

// maRootTag stands for the pin root in map-attrs.json, and maTmpTag for
// the pin root outside bpffs.
const (
	maRootTag = "<root>"
	maTmpTag  = "<tmp>"
)

// mapAttrsMaps are the maps of map_attrs.bpf.o, so a test can leave all but
// one out of the load.
var mapAttrsMaps = []string{"numa", "numa_far", "bloom", "bloom_ulong", "far_arena"}

// The values the map-attrs scenario stores in pinned[0] before
// count_pinned runs, sets as bloom_ulong's map_extra, gives the bloom filter
// it reuses, and puts the numa map on.
const (
	maPinnedStart = 0x1000
	maSetExtra    = 7
	maReusedExtra = 9
	maOfflineNode = 255
	maBloomExtra  = 3
	maOtherExtra  = 4
)

// maFixture is map-attrs.json, which the map-attrs oracle scenario writes:
// a load that pins a map under a new pin root, a load that reuses it, an
// object whose definition does not match it, once more after a map it
// reuses first, pin paths set before a load and BpfObjectPinMaps, a pin
// root off bpffs, maps with a NUMA node and map_extra, a bloom filter
// loaded over pinned ones, a reused bloom filter, a NUMA node no machine
// has and the refused definitions.
type maFixture struct {
	First          maFirst      `json:"first"`
	Reuse          maReuse      `json:"reuse"`
	Mismatch       maMismatch   `json:"mismatch"`
	ReusedMismatch maMismatch   `json:"reused_mismatch"`
	SetPinPath     maSetPinPath `json:"set_pin_path"`
	NotBpffs       maPinnedLoad `json:"not_bpffs"`
	Attrs          maAttrs      `json:"attrs"`
	ExtraReuse     maExtraReuse `json:"extra_reuse"`
	ReuseFD        maReuseFD    `json:"reuse_fd"`
	Numa           maNuma       `json:"numa"`
	Errors         []mimError   `json:"errors"`
}

// maPin is a map's pin path, with the pin root as maRootTag, whether it
// reports pinned and whether something is pinned at its path.
type maPin struct {
	Name      string `json:"name"`
	PinPath   string `json:"pin_path"`
	IsPinned  bool   `json:"is_pinned"`
	PinExists bool   `json:"pin_exists"`
}

// maMapAttrs is a map's definition with its NUMA node and map_extra.
type maMapAttrs struct {
	Name       string `json:"name"`
	Type       uint32 `json:"type"`
	KeySize    uint32 `json:"key_size"`
	ValueSize  uint32 `json:"value_size"`
	MaxEntries uint32 `json:"max_entries"`
	MapFlags   uint32 `json:"map_flags"`
	NumaNode   uint32 `json:"numa_node"`
	MapExtra   uint64 `json:"map_extra"`
}

// maFirst is the first load of map_pin.bpf.o under an empty pin root.
type maFirst struct {
	LoadErrno        int32   `json:"load_errno"`
	Maps             []maPin `json:"maps"`
	SetMapExtraErrno int32   `json:"set_map_extra_errno"`
	SetNumaNodeErrno int32   `json:"set_numa_node_errno"`
	Count            uint64  `json:"count"`
}

// maReuse is the second load of map_pin.bpf.o, which takes the pinned map.
type maReuse struct {
	LoadErrno     int32      `json:"load_errno"`
	Maps          []maPin    `json:"maps"`
	Pinned        maMapAttrs `json:"pinned"`
	SameMap       bool       `json:"same_map"`
	Count         uint64     `json:"count"`
	CountAfterRun uint64     `json:"count_after_run"`
}

// maMismatch is a failed load of map_pin_mismatch.bpf.o: the first, which
// names its object, or the one after its fresh map was pinned.
type maMismatch struct {
	Object      string  `json:"object,omitempty"`
	LoadErrno   int32   `json:"load_errno"`
	LoadWarning string  `json:"load_warning"`
	Maps        []maPin `json:"maps"`
}

// maPinnedLoad is a load with one pinned map of interest: its errno,
// libbpf's first warning with the pin root as a tag, and whether that map
// reports pinned.
type maPinnedLoad struct {
	LoadErrno   int32  `json:"load_errno"`
	LoadWarning string `json:"load_warning"`
	IsPinned    bool   `json:"is_pinned"`
}

// maExtraReuse is the load of bloom over a pinned bloom filter with its own
// map_extra and over one with another.
type maExtraReuse struct {
	Same  maPinnedLoad `json:"same"`
	Other maPinnedLoad `json:"other"`
}

// maPinList is the pins of an object's maps.
type maPinList struct {
	Maps []maPin `json:"maps"`
}

// maPinMaps is BpfObjectPinMaps with the maps' own pin paths, then under
// <root>/all.
type maPinMaps struct {
	OwnErrno int32     `json:"own_errno"`
	Maps     []maPin   `json:"maps"`
	AllErrno int32     `json:"all_errno"`
	AfterAll maPinList `json:"after_all"`
}

// maSetPinPath is the load of map_pin.bpf.o with pinned's pin path cleared
// and unpinned given one.
type maSetPinPath struct {
	LoadErrno int32     `json:"load_errno"`
	Maps      []maPin   `json:"maps"`
	SameMap   bool      `json:"same_map"`
	PinMaps   maPinMaps `json:"pin_maps"`
}

// maKernelMap is what the kernel reports for a loaded map: every scalar
// of its info but the ids, which change from run to run, and whether its
// BTF is the object's instead of the BTF id.
type maKernelMap struct {
	Name                  string `json:"name"`
	Type                  uint32 `json:"type"`
	KeySize               uint32 `json:"key_size"`
	ValueSize             uint32 `json:"value_size"`
	MaxEntries            uint32 `json:"max_entries"`
	MapFlags              uint32 `json:"map_flags"`
	KernelName            string `json:"kernel_name"`
	Ifindex               uint32 `json:"ifindex"`
	BtfVmlinuxValueTypeID uint32 `json:"btf_vmlinux_value_type_id"`
	NetnsDev              uint64 `json:"netns_dev"`
	NetnsIno              uint64 `json:"netns_ino"`
	ObjectBTF             bool   `json:"object_btf"`
	BtfKeyTypeID          uint32 `json:"btf_key_type_id"`
	BtfValueTypeID        uint32 `json:"btf_value_type_id"`
	BtfVmlinuxID          uint32 `json:"btf_vmlinux_id"`
	MapExtra              uint64 `json:"map_extra"`
}

// maAttrs is the load of map_attrs.bpf.o without far_arena.
type maAttrs struct {
	SetMapExtraErrno      int32         `json:"set_map_extra_errno"`
	Maps                  []maMapAttrs  `json:"maps"`
	LoadErrno             int32         `json:"load_errno"`
	KernelMaps            []maKernelMap `json:"kernel_maps"`
	SetMapExtraAfterErrno int32         `json:"set_map_extra_after_errno"`
	SetNumaNodeAfterErrno int32         `json:"set_numa_node_after_errno"`
}

// maReuseFD is BpfMapReuseFD of a bloom filter onto bloom.
type maReuseFD struct {
	ReuseErrno       int32  `json:"reuse_errno"`
	MapExtra         uint64 `json:"map_extra"`
	SetMapExtraErrno int32  `json:"set_map_extra_errno"`
}

// maNuma is the load of map_attrs.bpf.o's numa map on maOfflineNode.
type maNuma struct {
	SetNumaNodeErrno int32  `json:"set_numa_node_errno"`
	NumaNode         uint32 `json:"numa_node"`
	LoadErrno        int32  `json:"load_errno"`
}

func readMaFixture(t *testing.T) maFixture {
	t.Helper()

	var f maFixture
	readOracleJSON(t, "map-attrs.json", &f)
	if len(f.First.Maps) == 0 || len(f.Attrs.Maps) == 0 || len(f.Errors) == 0 {
		t.Fatalf("fixture has %d pins, %d attribute maps and %d errors", len(f.First.Maps), len(f.Attrs.Maps), len(f.Errors))
	}
	return f
}

// rootText returns text with the first occurrence of root replaced by
// maRootTag, as the map-attrs scenario prints paths and messages.
func rootText(root, text string) string {
	return strings.Replace(text, root, maRootTag, 1)
}

// maMapAttrsOf records the definition, NUMA node and map_extra of m.
func maMapAttrsOf(m *BpfMap) maMapAttrs {
	return maMapAttrs{
		Name:       BpfMapName(m),
		Type:       uint32(BpfMapTypeOf(m)),
		KeySize:    BpfMapKeySize(m),
		ValueSize:  BpfMapValueSize(m),
		MaxEntries: BpfMapMaxEntries(m),
		MapFlags:   BpfMapMapFlags(m),
		NumaNode:   BpfMapNumaNode(m),
		MapExtra:   BpfMapMapExtra(m),
	}
}

// TestOpenMapPinOracle compares the open of map_pin.bpf.o without options
// with libbpf: pinned, whose definition asks for LIBBPF_PIN_BY_NAME, gets
// /sys/fs/bpf/pinned as its pin path, and the other maps none.
func TestOpenMapPinOracle(t *testing.T) {
	checkOpenFixture(t, openProg(t, mapPinObject), loadOpenFixture(t, "open-map-pin.json"))
}

// TestOpenMapAttrsOracle compares the open of map_attrs.bpf.o with libbpf:
// the NUMA node and BPF_F_NUMA_NODE of numa, and map_extra in each form
// bpf_helpers.h writes it, a pointer, an enum and an enum64.
func TestOpenMapAttrsOracle(t *testing.T) {
	checkOpenFixture(t, openProg(t, mapAttrsObject), loadOpenFixture(t, "open-map-attrs.json"))
}

// TestMapPinRootPath checks the pin path the open gives map_pin.bpf.o's
// pinned under a PinRootPath: the root, a slash and the map name, with
// nothing cleaned, so a trailing slash doubles and dots stay; the maps that
// ask for no pinning get none. A pin path of PATH_MAX bytes or more fails
// the open with ENAMETOOLONG and libbpf's message, one byte less does not.
func TestMapPinRootPath(t *testing.T) {
	longest := strings.Repeat("r", unix.PathMax-1-len("/pinned"))
	for _, tc := range []struct {
		root, want string
	}{
		{"/sys/fs/bpf/app", "/sys/fs/bpf/app/pinned"},
		{"/sys/fs/bpf/app/", "/sys/fs/bpf/app//pinned"},
		{"/sys/fs/bpf/my.app", "/sys/fs/bpf/my.app/pinned"},
		{"", "/pinned"},
		{longest, longest + "/pinned"},
	} {
		obj := openProgOpts(t, mapPinObject, &BpfObjectOpenOpts{PinRootPath: &tc.root})
		if got := BpfMapPinPath(BpfObjectFindMapByName(obj, "pinned")); got != tc.want {
			t.Errorf("root %.20q: pin path %.40q, want %.40q", tc.root, got, tc.want)
		}
		for _, name := range []string{"plain", "unpinned"} {
			if got := BpfMapPinPath(BpfObjectFindMapByName(obj, name)); got != "" {
				t.Errorf("root %.20q: %s has pin path %q", tc.root, name, got)
			}
		}
	}

	tooLong := longest + "r"
	_, err := BpfObjectOpenFile(progsDir+"/"+mapPinObject, &BpfObjectOpenOpts{PinRootPath: &tooLong})
	var lerr *Error
	if !errors.Is(err, unix.ENAMETOOLONG) || !errors.As(err, &lerr) || lerr.Log != "map 'pinned': couldn't build pin path." {
		t.Errorf("root of %d bytes: %v, want ENAMETOOLONG", len(tooLong), err)
	}
}

// TestMapAttrsErrorsOracle opens each object whose pinning, numa_node or
// map_extra member libbpf refuses and compares the errno and libbpf's
// message.
func TestMapAttrsErrorsOracle(t *testing.T) {
	for _, want := range readMaFixture(t).Errors {
		got := mimError{Object: want.Object}
		obj, err := BpfObjectOpenFile(progsDir+"/"+want.Object, nil)
		if err == nil {
			BpfObjectClose(obj)
		}
		got.OpenErrno = int32(errnoOf(err))
		var lerr *Error
		if errors.As(err, &lerr) {
			got.OpenWarning = lerr.Log
		}
		compareOracle(t, want.Object, got, want)
	}
}

// TestGetMapFieldLong reads map_extra members of each shape: a pointer to
// an array, an unsigned enum, whose 32-bit value 0x80000000 is
// zero-extended, a signed enum, whose same bits are sign-extended, and an
// enum64; and refuses an int, an enum of two values and a pointer to an int
// with libbpf's messages.
func TestGetMapFieldLong(t *testing.T) {
	b := newTestBTF()
	u32 := b.sized("unsigned int", btf.KindInt, 4)
	arr := b.add("", btf.Type{Kind: btf.KindArray, Array: &btf.Array{Type: u32, IndexType: u32, Nelems: 3}})
	ptr := b.ref("", btf.KindPtr, arr)
	enum := b.add("", btf.Type{Kind: btf.KindEnum, Vlen: 1, SizeOrType: 4, Enums: []btf.Enum{{Value: -0x80000000}}})
	signedEnum := b.add("", btf.Type{Kind: btf.KindEnum, KindFlag: true, Vlen: 1, SizeOrType: 4, Enums: []btf.Enum{{Value: -0x80000000}}})
	enum64 := b.add("", btf.Type{Kind: btf.KindEnum64, Vlen: 1, SizeOrType: 8, Enum64s: []btf.Enum64{{Value: 1 << 44}}})
	pair := b.add("", btf.Type{Kind: btf.KindEnum, Vlen: 2, SizeOrType: 4, Enums: []btf.Enum{{Value: 1}, {Value: 2}}})
	intPtr := b.ref("", btf.KindPtr, u32)
	spec := b.spec(t)

	for _, tc := range []struct {
		name string
		typ  uint32
		want uint64
		log  string
	}{
		{"pointer", ptr, 3, ""},
		{"unsigned enum", enum, 0x80000000, ""},
		{"signed enum", signedEnum, 0xffffffff80000000, ""},
		{"enum64", enum64, 1 << 44, ""},
		{"int", u32, 0, "map 'm': attr 'map_extra': expected ENUM or ENUM64, got int."},
		{"pair", pair, 0, "map 'm': attr 'map_extra': invalid __ulong"},
		{"int pointer", intPtr, 0, "map 'm': attr 'map_extra': expected ARRAY, got int."},
	} {
		got, err := getMapFieldLong(spec, "m", btf.Member{Name: "map_extra", Type: tc.typ})
		var lerr *Error
		switch {
		case tc.log == "" && (err != nil || got != tc.want):
			t.Errorf("%s: %#x, %v, want %#x", tc.name, got, err, tc.want)
		case tc.log != "" && (!errors.As(err, &lerr) || lerr.Errno != unix.EINVAL || lerr.Log != tc.log):
			t.Errorf("%s: %v, want EINVAL with %q", tc.name, err, tc.log)
		}
	}
}

// TestMapAttrsSetters checks BpfMapSetMapExtra and BpfMapSetNumaNode: both
// change the value BpfObjectLoad will create the map with before the map
// counts as created, are EBUSY once it does, after BpfMapReuseFD or a load
// attempt, and EINVAL for a nil map and a map of a closed object.
func TestMapAttrsSetters(t *testing.T) {
	obj := openProg(t, mapAttrsObject)
	bloom := BpfObjectFindMapByName(obj, "bloom")
	numa := BpfObjectFindMapByName(obj, "numa")
	mustSucceed(t, "set map_extra", BpfMapSetMapExtra(bloom, maSetExtra))
	mustSucceed(t, "set numa_node", BpfMapSetNumaNode(numa, 1))
	if BpfMapMapExtra(bloom) != maSetExtra || BpfMapNumaNode(numa) != 1 {
		t.Errorf("map_extra %d, numa_node %d after the sets", BpfMapMapExtra(bloom), BpfMapNumaNode(numa))
	}
	if BpfMapMapExtra(nil) != 0 || BpfMapNumaNode(nil) != 0 {
		t.Error("a nil map has a map_extra or NUMA node")
	}

	for _, tc := range []struct {
		what  string
		m     *BpfMap
		errno unix.Errno
	}{
		{"nil map", nil, unix.EINVAL},
		{"closed object", &BpfMap{obj: &BpfObject{closed: true}}, unix.EINVAL},
		{"reused map", &BpfMap{reused: true}, unix.EBUSY},
		{"prepared", &BpfMap{obj: &BpfObject{state: objPrepared}}, unix.EBUSY},
	} {
		checkMapOpError(t, tc.what, BpfMapSetMapExtra(tc.m, 1), "bpf_map__set_map_extra", tc.errno)
		checkMapOpError(t, tc.what, BpfMapSetNumaNode(tc.m, 1), "bpf_map__set_numa_node", tc.errno)
	}
}

// TestMapCreateAttrNumaExtra checks the BPF_MAP_CREATE attributes of
// map_attrs.bpf.o's maps: numa's NUMA node and flags, as set, numa_far's
// node from its definition, each bloom filter's map_extra, and none for
// far_arena, whose arena is mapped where the kernel places it.
func TestMapCreateAttrNumaExtra(t *testing.T) {
	obj := openProg(t, mapAttrsObject)
	mustSucceed(t, "set numa_node", BpfMapSetNumaNode(BpfObjectFindMapByName(obj, "numa"), 3))

	for _, tc := range []struct {
		name     string
		flags    uint32
		numaNode uint32
		mapExtra uint64
	}{
		{"numa", unix.BPF_F_NUMA_NODE, 3, 0},
		{"numa_far", 0, 3, 0},
		{"bloom", 0, 0, 3},
		{"bloom_ulong", 0, 0, 5},
		{"far_arena", unix.BPF_F_MMAPABLE, 0, 0},
	} {
		attr := newMapCreateAttr(BpfObjectFindMapByName(obj, tc.name), 0, 0)
		if attr.MapFlags != tc.flags || attr.NumaNode != tc.numaNode || attr.MapExtra != tc.mapExtra {
			t.Errorf("%s: flags %#x, numa_node %d, map_extra %d, want %#x, %d, %d", tc.name,
				attr.MapFlags, attr.NumaNode, attr.MapExtra, tc.flags, tc.numaNode, tc.mapExtra)
		}
	}
}

// TestLinkerMapDefsMatchNumaPinning checks that the linker refuses two
// definitions of a map that differ in numa_node or pinning with libbpf's
// reason, and does not compare map_extra.
func TestLinkerMapDefsMatchNumaPinning(t *testing.T) {
	base := BpfMap{mapType: BPF_MAP_TYPE_ARRAY, keySize: 4, valueSize: 4, maxEntries: 1}
	for _, tc := range []struct {
		what   string
		change func(m *BpfMap)
		reason string
	}{
		{"numa_node", func(m *BpfMap) { m.numaNode = 1 }, "global 'm': map numa_node mismatch"},
		{"pinning", func(m *BpfMap) { m.pinning = libbpfPinByName }, "global 'm': map pinning mismatch"},
		{"map_extra", func(m *BpfMap) { m.mapExtra = 3 }, ""},
	} {
		main, extra := base, base
		tc.change(&extra)
		err := mapDefsMatch("m", nil, &main, nil, &extra)
		var lerr *Error
		switch {
		case tc.reason == "" && err != nil:
			t.Errorf("%s: %v, want a match", tc.what, err)
		case tc.reason != "" && (!errors.As(err, &lerr) || lerr.Errno != unix.EINVAL || lerr.Log != tc.reason):
			t.Errorf("%s: %v, want EINVAL with %q", tc.what, err, tc.reason)
		}
	}
}
