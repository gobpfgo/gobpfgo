// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

const (
	arenaObject = "arena.bpf.o"
	// arenaSetCounter is arena_counter's value in the image the tests and
	// the oracle set before the load.
	arenaSetCounter = 100
)

// arenaFixture is arena.json, which the arena oracle scenario writes.
type arenaFixture struct {
	Kernel   string `json:"kernel"`
	PageSize int    `json:"page_size"`
	Open     struct {
		Maps          []arenaMapSpec `json:"maps"`
		SetShortErrno int32          `json:"set_short_errno"`
		SetErrno      int32          `json:"set_errno"`
	} `json:"open"`
	LoadErrno int32          `json:"load_errno"`
	Arena     arenaLoaded    `json:"arena"`
	Programs  []arenaProgram `json:"programs"`
	Run       struct {
		Bss          string `json:"bss"`
		InitialValue string `json:"initial_value"`
		Tail         string `json:"tail"`
	} `json:"run"`
	FailedLoad struct {
		LoadErrno    int32  `json:"load_errno"`
		InitialValue string `json:"initial_value"`
	} `json:"failed_load"`
	Named struct {
		Object       string         `json:"object"`
		Maps         []arenaMapSpec `json:"maps"`
		SetErrno     int32          `json:"set_errno"`
		LoadErrno    int32          `json:"load_errno"`
		InitialValue *string        `json:"initial_value"`
	} `json:"named"`
	Errors []arenaError `json:"errors"`
}

// arenaMapSpec is a map after the open; only the ARENA map has an
// InitialValue, and it is absent when libbpf returned NULL.
type arenaMapSpec struct {
	Name         string  `json:"name"`
	Type         uint32  `json:"type"`
	MapFlags     uint32  `json:"map_flags"`
	MaxEntries   uint32  `json:"max_entries"`
	KeySize      uint32  `json:"key_size"`
	ValueSize    uint32  `json:"value_size"`
	Internal     bool    `json:"internal"`
	InitialValue *string `json:"initial_value,omitempty"`
}

// arenaLoaded is the ARENA map after the load: the kernel's map info, the
// initial value, the errno of a set and the end of the arena.
type arenaLoaded struct {
	Type         uint32 `json:"type"`
	KeySize      uint32 `json:"key_size"`
	ValueSize    uint32 `json:"value_size"`
	MaxEntries   uint32 `json:"max_entries"`
	MapFlags     uint32 `json:"map_flags"`
	InitialValue string `json:"initial_value"`
	SetErrno     int32  `json:"set_errno"`
	Tail         string `json:"tail"`
}

// arenaProgram is a program after the load: how many maps the kernel bound
// to it and its final instructions, map descriptors replaced by map
// indexes.
type arenaProgram struct {
	Name     string `json:"name"`
	NrMapIDs uint32 `json:"nr_map_ids"`
	Insns    string `json:"insns"`
}

// arenaError is a refused object: the open errno and warning, and for an
// object that opens, the load errno and warning.
type arenaError struct {
	Object      string `json:"object"`
	OpenErrno   int32  `json:"open_errno"`
	OpenWarning string `json:"open_warning"`
	LoadErrno   *int32 `json:"load_errno"`
	LoadWarning string `json:"load_warning"`
}

func readArenaFixture(t *testing.T) arenaFixture {
	t.Helper()

	var f arenaFixture
	readOracleJSON(t, "arena.json", &f)
	return f
}

// findArenaMap returns obj's ARENA map, failing the test when it has none.
func findArenaMap(t *testing.T, obj *BpfObject) *BpfMap {
	t.Helper()

	for _, m := range objectMaps(obj) {
		if BpfMapTypeOf(m) == BPF_MAP_TYPE_ARENA {
			return m
		}
	}
	t.Fatal("no ARENA map")
	return nil
}

// arenaMapSpecs records obj's maps as the oracle does after the open.
func arenaMapSpecs(obj *BpfObject) []arenaMapSpec {
	var specs []arenaMapSpec
	for _, m := range objectMaps(obj) {
		spec := arenaMapSpec{
			Name:       BpfMapName(m),
			Type:       uint32(BpfMapTypeOf(m)),
			MapFlags:   BpfMapMapFlags(m),
			MaxEntries: BpfMapMaxEntries(m),
			KeySize:    BpfMapKeySize(m),
			ValueSize:  BpfMapValueSize(m),
			Internal:   BpfMapIsInternal(m),
		}
		if BpfMapTypeOf(m) == BPF_MAP_TYPE_ARENA {
			spec.InitialValue = hexOrNil(BpfMapInitialValue(m))
		}
		specs = append(specs, spec)
	}
	return specs
}

// hexOrNil returns b in hex, or nil for a nil slice, as the oracle prints
// an initial value or leaves it out for NULL.
func hexOrNil(b []byte) *string {
	if b == nil {
		return nil
	}
	s := fmt.Sprintf("%x", b)
	return &s
}

func compareArenaMapSpecs(t *testing.T, what string, got, want []arenaMapSpec) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("%s: %d maps, want %d", what, len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		sameValue := describeInitialValue(g.InitialValue) == describeInitialValue(w.InitialValue)
		g.InitialValue, w.InitialValue = nil, nil
		if g != w || !sameValue {
			t.Errorf("%s: map %d = %+v, want %+v", what, i, describeArenaMap(got[i]), describeArenaMap(want[i]))
		}
	}
}

func describeArenaMap(m arenaMapSpec) string {
	value := describeInitialValue(m.InitialValue)
	m.InitialValue = nil
	return fmt.Sprintf("%+v initial_value=%s", m, value)
}

// describeInitialValue returns the hex of an initial value, or <nil> for
// one libbpf returned as NULL.
func describeInitialValue(value *string) string {
	if value == nil {
		return "<nil>"
	}
	return *value
}

// arenaImage returns a copy of the ARENA map's initial value with
// arena_counter, its first 8 bytes, set to arenaSetCounter, the image the
// oracle sets before the load.
func arenaImage(t *testing.T, value []byte) []byte {
	t.Helper()

	if len(value) < 8 {
		t.Fatalf("arena initial value of %d bytes", len(value))
	}
	image := bytes.Clone(value)
	binary.NativeEndian.PutUint64(image, arenaSetCounter)
	return image
}

// setArenaImage sets the image of arenaImage on the ARENA map m as the
// oracle does: first one byte short, then whole. It returns the image and
// both errnos.
func setArenaImage(t *testing.T, m *BpfMap) (image []byte, shortErrno, errno int32) {
	t.Helper()

	image = arenaImage(t, BpfMapInitialValue(m))
	shortErrno = int32(errnoOf(BpfMapSetInitialValue(m, image[:len(image)-1])))
	errno = int32(errnoOf(BpfMapSetInitialValue(m, image)))
	return image, shortErrno, errno
}

// fixtureArenaSpec returns the fixture's ARENA map after the open, which
// must have an initial value.
func fixtureArenaSpec(t *testing.T, f arenaFixture) arenaMapSpec {
	t.Helper()

	for _, m := range f.Open.Maps {
		if m.Type == uint32(BPF_MAP_TYPE_ARENA) && m.InitialValue != nil {
			return m
		}
	}
	t.Fatal("fixture has no ARENA map initial value")
	return arenaMapSpec{}
}

// fixtureArenaImage is the image the oracle set: the fixture's initial
// value after the open with arena_counter replaced.
func fixtureArenaImage(t *testing.T, f arenaFixture) []byte {
	t.Helper()
	return arenaImage(t, mustDecodeHex(t, *fixtureArenaSpec(t, f).InitialValue))
}

// fixtureArenaDataOff is where libbpf placed the globals in the fixture's
// run: at the end of the arena when the arena's end held the image after
// the load, the pointers it stores aside, at its start otherwise.
func fixtureArenaDataOff(t *testing.T, f arenaFixture) int {
	t.Helper()

	image, ptrs := fixtureArenaImage(t, f), arenaObjectPtrs(t)
	if !bytes.Equal(maskArenaPtrs(mustDecodeHex(t, f.Arena.Tail), ptrs), maskArenaPtrs(image, ptrs)) {
		return 0
	}
	return f.PageSize*int(fixtureArenaSpec(t, f).MaxEntries) - roundup(len(image), f.PageSize)
}

// arenaObjectPtrs returns the pointers the global __arena variables of
// arena.bpf.o store, as the open collects them.
func arenaObjectPtrs(t *testing.T) []arenaPtr {
	t.Helper()
	return slices.Clone(findArenaMap(t, openProg(t, arenaObject)).arenaPtrs)
}

// maskArenaPtrs returns a copy of b, the arena's bytes from where the
// globals start, with the 8 bytes of each pointer in ptrs cleared: the load
// stores an address there, which differs from one process to the next.
func maskArenaPtrs(b []byte, ptrs []arenaPtr) []byte {
	out := bytes.Clone(b)
	for _, p := range ptrs {
		if p.at >= 0 && p.at+8 <= len(out) {
			clear(out[p.at : p.at+8])
		}
	}
	return out
}

// normalizeMapFDs returns a copy of insns, the code of a program of obj,
// with the descriptor of each map ld_imm64 replaced by the map's index, as
// the oracle prints it.
func normalizeMapFDs(obj *BpfObject, insns []byte) []byte {
	out := bytes.Clone(insns)
	maps := objectMaps(obj)
	for off := 0; off+2*bpfInsnLength <= len(out); off += bpfInsnLength {
		insn := decodeBpfInsn(out[off:])
		if insn.Code != bpfLD|bpfImm|bpfSizeDW {
			continue
		}
		if insn.Src == bpfPseudoMapFD || insn.Src == bpfPseudoMapValue {
			idx := -1
			for i, m := range maps {
				if m.fd == int(insn.Imm) {
					idx = i
					break
				}
			}
			binary.NativeEndian.PutUint32(out[off+4:], uint32(int32(idx)))
		}
		off += bpfInsnLength
	}
	return out
}

// shiftArenaLoads returns a copy of insns, as the oracle prints them, with
// delta added to the offset of every map value load from the map at index
// arenaIdx: the code libbpf would have built with its globals that much
// further into the arena.
func shiftArenaLoads(insns []byte, arenaIdx int, delta int) []byte {
	out := bytes.Clone(insns)
	for off := 0; off+2*bpfInsnLength <= len(out); off += bpfInsnLength {
		insn := decodeBpfInsn(out[off:])
		if insn.Code != bpfLD|bpfImm|bpfSizeDW {
			continue
		}
		if insn.Src == bpfPseudoMapValue && int(insn.Imm) == arenaIdx {
			imm := binary.NativeEndian.Uint32(out[off+12:])
			binary.NativeEndian.PutUint32(out[off+12:], imm+uint32(delta))
		}
		off += bpfInsnLength
	}
	return out
}

// TestArenaOpenOracle compares the open of arena.bpf.o and arena_named.bpf.o
// with libbpf: the maps, the ARENA map's initial value, the global __arena
// variables of .addr_space.1 or nothing for a section named .arena, and the
// errnos of setting it.
func TestArenaOpenOracle(t *testing.T) {
	f := readArenaFixture(t)

	obj := openProg(t, arenaObject)
	compareArenaMapSpecs(t, arenaObject, arenaMapSpecs(obj), f.Open.Maps)
	m := findArenaMap(t, obj)
	image, shortErrno, errno := setArenaImage(t, m)
	if shortErrno != f.Open.SetShortErrno || errno != f.Open.SetErrno {
		t.Errorf("set errnos = %d, %d, want %d, %d", shortErrno, errno, f.Open.SetShortErrno, f.Open.SetErrno)
	}
	if got := BpfMapInitialValue(m); !bytes.Equal(got, image) {
		t.Errorf("initial value after the set = %x, want %x", got, image)
	}
	if BpfMapIsInternal(m) || BpfObjectFindMapByName(obj, "arena") != m {
		t.Errorf("ARENA map: internal %v, found by name %v", BpfMapIsInternal(m), BpfObjectFindMapByName(obj, "arena") == m)
	}

	named := openProg(t, f.Named.Object)
	compareArenaMapSpecs(t, f.Named.Object, arenaMapSpecs(named), f.Named.Maps)
	if errno := int32(errnoOf(BpfMapSetInitialValue(findArenaMap(t, named), []byte{0}))); errno != f.Named.SetErrno {
		t.Errorf("%s: set errno = %d, want %d", f.Named.Object, errno, f.Named.SetErrno)
	}
}

// TestArenaOpenErrors replays the refused objects: no ARENA map is ENOENT,
// two are EINVAL and a reference without a .maps section is
// LIBBPF_ERRNO__RELOC, from the file and from memory, and an arena too
// small for the globals fails the load with E2BIG before any system call.
// Each error carries libbpf's warning.
func TestArenaOpenErrors(t *testing.T) {
	f := readArenaFixture(t)
	if len(f.Errors) == 0 {
		t.Fatal("fixture has no error cases")
	}
	for _, want := range f.Errors {
		t.Run(want.Object, func(t *testing.T) {
			if want.OpenErrno != 0 {
				_, err := BpfObjectOpenFile(progsDir+"/"+want.Object, nil)
				checkArenaError(t, "open", err, "bpf_object__open", want.OpenErrno, want.OpenWarning)
				data, readErr := os.ReadFile(progsDir + "/" + want.Object)
				mustSucceed(t, "read", readErr)
				_, err = BpfObjectOpenMem(data, nil)
				checkArenaError(t, "open from memory", err, "bpf_object__open", want.OpenErrno, want.OpenWarning)
				return
			}
			if want.LoadErrno == nil {
				t.Fatal("case opens and has no load errno")
			}
			obj := openProg(t, want.Object)
			checkArenaError(t, "load", BpfObjectLoad(obj), "bpf_object__relocate", *want.LoadErrno, want.LoadWarning)
		})
	}
}

func checkArenaError(t *testing.T, what string, err error, op string, errno int32, warning string) {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Op != op || int32(e.Errno) != errno || e.Log != warning {
		t.Errorf("%s: error = %#v, want op %s, errno %d and log %q", what, err, op, errno, warning)
	}
}

// relocateArena relocates arena.bpf.o with each map's index standing in for
// its descriptor and fullRange standing in for the full-range offset probe,
// and returns each program's code by name, map descriptors normalized.
func relocateArena(t *testing.T, fullRange func() bool) (*BpfObject, map[string][]byte) {
	t.Helper()

	obj := openProg(t, arenaObject)
	restore := setMapFDs(obj.maps, func(i int) int { return i })
	defer restore()
	codes, _, err := relocateObject(obj, objectExt(t, obj), nil, argCtxTagSupported, declTagSupported, fullRange)
	mustSucceed(t, "relocateObject", err)
	mustSucceed(t, "relocateObjectData", relocateObjectData(codes, nil))

	insns := make(map[string][]byte, len(codes))
	for _, code := range codes {
		insns[code.prog.name] = normalizeMapFDs(obj, code.insns)
	}
	return obj, insns
}

// TestArenaRelocation relocates arena.bpf.o without a kernel and compares
// each program's code with libbpf's final instructions: each reference to a
// global __arena variable loads the ARENA map's value at the variable's
// offset, a static variable through the section symbol, plus where the
// globals are in the arena. The placement the fixture's kernel used gives
// libbpf's code exactly; the other placement moves every arena load by the
// difference.
func TestArenaRelocation(t *testing.T) {
	f := readArenaFixture(t)
	fixtureOff := fixtureArenaDataOff(t, f)
	for _, atEnd := range []bool{false, true} {
		t.Run(fmt.Sprintf("at end %v", atEnd), func(t *testing.T) {
			obj, insns := relocateArena(t, func() bool { return atEnd })
			if atEnd != (obj.arenaDataOff != 0) {
				t.Fatalf("arena data offset %d with the globals at the end %v", obj.arenaDataOff, atEnd)
			}
			arenaIdx := 0
			for _, want := range f.Programs {
				wantInsns := shiftArenaLoads(mustDecodeHex(t, want.Insns), arenaIdx, obj.arenaDataOff-fixtureOff)
				if got := insns[want.Name]; !bytes.Equal(got, wantInsns) {
					t.Errorf("%s:\n got %x\nwant %x", want.Name, got, wantInsns)
				}
			}
		})
	}
}

// TestArenaRecordRelocNoMap checks the load's own refusal of a reference to
// a global __arena variable without an ARENA map, which the open normally
// reports first.
func TestArenaRecordRelocNoMap(t *testing.T) {
	obj := openProg(t, arenaObject)
	p := findProgram(t, obj, "arena_rw")
	arena := obj.arenaMap
	obj.arenaMap = nil
	defer func() { obj.arenaMap = arena }()

	_, err := recordRelocs(obj, p, p.insns)
	want := "prog 'arena_rw': bad arena data relocation at insn 6, no arena maps defined"
	if err == nil || err.Error() != want {
		t.Errorf("recordRelocs = %v, want %q", err, want)
	}
}

// TestArenaInitialValueState follows the ARENA map's initial value without
// a kernel: the object's copy of the globals before the load, which the
// slice aliases, nil without globals, a load that fails before it maps the
// arena keeps the copy and refuses a set with EBUSY, and the close releases
// it.
func TestArenaInitialValueState(t *testing.T) {
	obj := openProg(t, arenaObject)
	m := findArenaMap(t, obj)
	value := BpfMapInitialValue(m)
	if len(value) != obj.arenaDataSz || &value[0] != &obj.arenaData[0] {
		t.Fatalf("initial value of %d bytes does not alias the object's %d", len(value), obj.arenaDataSz)
	}
	data := obj.elf.Sections[sectionIndexByName(obj.elf, ".addr_space.1")].Data
	bss := obj.elf.Sections[sectionIndexByName(obj.elf, ".bss.addr_space.1")]
	if !bytes.Equal(value[:min(len(value), len(data))], data) {
		t.Errorf("initial value %x, want .addr_space.1's bytes %x first", value, data)
	}
	if off := roundup(len(data), int(bss.Addralign)); len(value) != off+int(bss.Size) || slices.ContainsFunc(value[min(len(value), len(data)):], func(b byte) bool { return b != 0 }) {
		t.Errorf("initial value %x, want .bss.addr_space.1's %d zeros from offset %d", value, bss.Size, off)
	}
	checkMapOpError(t, "set a byte too many", BpfMapSetInitialValue(m, make([]byte, len(value)+1)), "bpf_map__set_initial_value", unix.EINVAL)

	small := openProg(t, "arena_small.bpf.o")
	sm := findArenaMap(t, small)
	if err := BpfObjectLoad(small); !errors.Is(err, unix.E2BIG) {
		t.Fatalf("load arena_small.bpf.o = %v, want E2BIG", err)
	}
	if got := BpfMapInitialValue(sm); len(got) != 4097 || got[0] != 1 {
		t.Errorf("initial value after the failed load: %d bytes", len(got))
	}
	checkMapOpError(t, "set after the failed load", BpfMapSetInitialValue(sm, make([]byte, 4097)), "bpf_map__set_initial_value", unix.EBUSY)

	BpfObjectClose(obj)
	if got := BpfMapInitialValue(m); got != nil {
		t.Errorf("initial value after close = %x, want nil", got)
	}
	if obj.arenaData != nil {
		t.Error("the object keeps its copy of the globals after close")
	}
}

// TestLayoutArena checks where the globals go: at the end of the arena with
// a full-range ld_imm64 offset, at its start without, E2BIG for an arena
// smaller than the globals' pages, and no probe for an object without an
// ARENA map.
func TestLayoutArena(t *testing.T) {
	page := os.Getpagesize()
	for _, tc := range []struct {
		fullRange bool
		want      int
	}{
		{false, 0},
		{true, 2*page - roundup(40, page)},
	} {
		obj := openProg(t, arenaObject)
		mustSucceed(t, "layoutArena", layoutArena(obj, func() bool { return tc.fullRange }))
		if obj.arenaDataOff != tc.want {
			t.Errorf("full range %v: offset %d, want %d", tc.fullRange, obj.arenaDataOff, tc.want)
		}
	}

	err := layoutArena(openProg(t, "arena_small.bpf.o"), func() bool { return true })
	want := fmt.Sprintf("map 'arena': declared ARENA map size (%d) is too small to hold global __arena variables of size 4097", page)
	checkArenaError(t, "small arena", err, "bpf_object__relocate", int32(unix.E2BIG), want)

	probed := false
	mustSucceed(t, "layoutArena without an arena", layoutArena(openProg(t, "kprobe.bpf.o"), func() bool { probed = true; return true }))
	if probed {
		t.Error("the probe ran for an object without an ARENA map")
	}
}

// TestBindArena checks the arena binding of a program load: the ARENA map
// takes slot 0 of the object's fd array, kfunc slots stay, and the count is
// the array's length; nothing is bound without an ARENA map, which skips
// the probe, without fd_array_cnt, for a map the load does not create or
// that has no descriptor, or for a program loaded for an interface.
func TestBindArena(t *testing.T) {
	probed := false
	plain := openProg(t, "kprobe.bpf.o")
	attr := &sys.ProgLoadAttr{}
	bindArena(plain, attr, func() bool { probed = true; return true })
	if probed || attr.FdArrayCnt != 0 || plain.fdArray != nil {
		t.Errorf("without an arena: probed %v, count %d, array %v", probed, attr.FdArrayCnt, plain.fdArray)
	}

	obj := openProg(t, arenaObject)
	m := obj.arenaMap
	for _, tc := range []struct {
		name       string
		fdArrayCnt bool
		autocreate bool
		fd         int
		ifindex    uint32
		fdArray    []int32
		want       []int32
	}{
		{name: "no fd_array_cnt", autocreate: true, fd: m.fd},
		{name: "not created", fdArrayCnt: true, fd: m.fd},
		{name: "no descriptor", fdArrayCnt: true, autocreate: true, fd: -1},
		{name: "interface", fdArrayCnt: true, autocreate: true, fd: m.fd, ifindex: 1},
		{name: "bound", fdArrayCnt: true, autocreate: true, fd: m.fd, want: []int32{int32(m.fd)}},
		{name: "kfunc slots", fdArrayCnt: true, autocreate: true, fd: m.fd, fdArray: []int32{0, 77}, want: []int32{int32(m.fd), 77}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd, autocreate := m.fd, m.autocreate
			defer func() { m.fd, m.autocreate, obj.fdArray = fd, autocreate, nil }()
			m.fd, m.autocreate, obj.fdArray = tc.fd, tc.autocreate, tc.fdArray

			attr := &sys.ProgLoadAttr{ProgIfindex: tc.ifindex}
			bindArena(obj, attr, func() bool { return tc.fdArrayCnt })
			wantCnt := uint32(len(tc.want))
			if tc.want == nil {
				tc.want = tc.fdArray
			}
			if attr.FdArrayCnt != wantCnt || fmt.Sprint(obj.fdArray) != fmt.Sprint(tc.want) {
				t.Errorf("count %d, array %v, want %d, %v", attr.FdArrayCnt, obj.fdArray, wantCnt, tc.want)
			}
		})
	}
}

// TestLdimm64FullRangeProbeInsns checks the full-range offset probe's
// program byte for byte: the ld_imm64 of the map value at offset 1 GiB into
// r1, and exit.
func TestLdimm64FullRangeProbeInsns(t *testing.T) {
	want := []byte{
		0x18, 0x21, 0, 0, 0x34, 0x12, 0, 0, // r1 = map_value(fd 0x1234) ll
		0, 0, 0, 0, 0, 0, 0, 0x40, // second half, offset 1 << 30
		0x95, 0, 0, 0, 0, 0, 0, 0, // exit
	}
	if got := ldimm64FullRangeProbeInsns(0x1234); !bytes.Equal(got, want) {
		t.Errorf("insns = %x, want %x", got, want)
	}
}

// TestArenaDefaultMaxEntries opens arena_default.bpf.o, whose ARENA map
// sets no max_entries, and compares it with libbpf: the open makes the
// arena 4 GiB, as many pages as that takes on this kernel. With a kernel
// that has arenas, the load maps all of it. The fixture comes from a
// kernel with 4 KiB pages, so its max_entries is scaled to this kernel's.
func TestArenaDefaultMaxEntries(t *testing.T) {
	obj := openProg(t, "arena_default.bpf.o")
	f := loadOpenFixture(t, "open-arena-default.json")
	f.Maps[0].MaxEntries = uint32(uint64(f.Maps[0].MaxEntries) * 4096 / uint64(os.Getpagesize()))
	checkOpenFixture(t, obj, f)
	m := findArenaMap(t, obj)
	if got, want := BpfMapMaxEntries(m), uint32(1<<32/os.Getpagesize()); got != want {
		t.Fatalf("max_entries = %d, want %d", got, want)
	}

	skipWithoutArena(t)
	loadOrSkip(t, obj)
	if got := len(m.mmaped); got != 1<<32 {
		t.Errorf("arena mapping of %d bytes, want 4 GiB", got)
	}
}
