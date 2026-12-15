// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// openFixtureMap is one map of an open scenario fixture.
type openFixtureMap struct {
	Name           string `json:"name"`
	Type           uint32 `json:"type"`
	KeySize        uint32 `json:"key_size"`
	ValueSize      uint32 `json:"value_size"`
	MaxEntries     uint32 `json:"max_entries"`
	MapFlags       uint32 `json:"map_flags"`
	BtfKeyTypeID   uint32 `json:"btf_key_type_id"`
	BtfValueTypeID uint32 `json:"btf_value_type_id"`
	PinPath        string `json:"pin_path"`
	NumaNode       uint32 `json:"numa_node"`
	MapExtra       uint64 `json:"map_extra"`
}

// openFixtureMapOf records m as the open scenario prints a map.
func openFixtureMapOf(m *BpfMap) openFixtureMap {
	return openFixtureMap{
		Name:           BpfMapName(m),
		Type:           uint32(BpfMapTypeOf(m)),
		KeySize:        BpfMapKeySize(m),
		ValueSize:      BpfMapValueSize(m),
		MaxEntries:     BpfMapMaxEntries(m),
		MapFlags:       BpfMapMapFlags(m),
		BtfKeyTypeID:   BpfMapBtfKeyTypeID(m),
		BtfValueTypeID: BpfMapBtfValueTypeID(m),
		PinPath:        BpfMapPinPath(m),
		NumaNode:       BpfMapNumaNode(m),
		MapExtra:       BpfMapMapExtra(m),
	}
}

// openFixtureKconfig is the .kconfig DATASEC of an open scenario fixture
// after open: its size and its variables in BTF order.
type openFixtureKconfig struct {
	Size uint32 `json:"size"`
	Vars []struct {
		Name    string `json:"name"`
		Offset  uint32 `json:"offset"`
		Size    uint32 `json:"size"`
		Linkage uint32 `json:"linkage"`
	} `json:"vars"`
}

type openFixture struct {
	ObjectName string `json:"object_name"`
	// PageSize is the oracle host's page size, which an object with a ring
	// buffer or user ring buffer map records because the open rounds their
	// sizes to it.
	PageSize int                 `json:"page_size"`
	Maps     []openFixtureMap    `json:"maps"`
	Kconfig  *openFixtureKconfig `json:"kconfig"`
	// BTF is the hex object BTF after open, before any load-time rewrite.
	BTF      string `json:"btf"`
	Programs []struct {
		Name               string `json:"name"`
		Type               uint32 `json:"type"`
		ExpectedAttachType uint32 `json:"expected_attach_type"`
		Section            string `json:"section"`
		InsnCnt            int    `json:"insn_cnt"`
	} `json:"programs"`
}

// loadOpenFixture reads an open scenario fixture from testdata/oracle.
func loadOpenFixture(t *testing.T, name string) openFixture {
	t.Helper()

	data, err := os.ReadFile("../testdata/oracle/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f openFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return f
}

type loadFixture struct {
	Kernel     string `json:"kernel"`
	ObjectName string `json:"object_name"`
	Maps       []struct {
		Name           string `json:"name"`
		Type           uint32 `json:"type"`
		ID             uint32 `json:"id"`
		KeySize        uint32 `json:"key_size"`
		ValueSize      uint32 `json:"value_size"`
		MaxEntries     uint32 `json:"max_entries"`
		MapFlags       uint32 `json:"map_flags"`
		BtfKeyTypeID   uint32 `json:"btf_key_type_id"`
		BtfValueTypeID uint32 `json:"btf_value_type_id"`
	} `json:"maps"`
	Programs []struct {
		Name          string `json:"name"`
		Type          uint32 `json:"type"`
		ID            uint32 `json:"id"`
		Section       string `json:"section"`
		InsnCnt       int    `json:"insn_cnt"`
		XlatedInsnCnt int    `json:"xlated_insn_cnt"`
		JitedProgLen  uint32 `json:"jited_prog_len"`
	} `json:"programs"`
}

// kernelRelease returns the running kernel release. The loaded program
// lengths depend on the verifier and the JIT, so the exact fixture values are
// only compared on the kernel that produced the fixture.
func kernelRelease(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatalf("read kernel release: %v", err)
	}
	return strings.TrimSpace(string(data))
}

func loadLoadFixture(t *testing.T) loadFixture {
	t.Helper()

	data, err := os.ReadFile("../testdata/oracle/load.json")
	if err != nil {
		t.Fatalf("read load fixture: %v", err)
	}
	var f loadFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse load fixture: %v", err)
	}
	return f
}

func TestBpfObjectOpenKprobe(t *testing.T) {
	f := loadOpenFixture(t, "open.json")

	obj, err := BpfObjectOpenFile("../testdata/progs/kprobe.bpf.o", nil)
	if err != nil {
		t.Fatalf("BpfObjectOpenFile: %v", err)
	}
	defer BpfObjectClose(obj)

	if got := BpfObjectName(obj); got != f.ObjectName {
		t.Fatalf("object name = %q, want %q", got, f.ObjectName)
	}
	if len(f.Maps) != 1 {
		t.Fatalf("fixture has %d maps, want 1", len(f.Maps))
	}
	if len(f.Programs) != 1 {
		t.Fatalf("fixture has %d programs, want 1", len(f.Programs))
	}

	m := BpfObjectNextMap(obj, nil)
	if m == nil {
		t.Fatal("no map in object")
	}
	wantMap := f.Maps[0]
	if got := BpfMapName(m); got != wantMap.Name {
		t.Fatalf("map name = %q, want %q", got, wantMap.Name)
	}
	if got := uint32(BpfMapTypeOf(m)); got != wantMap.Type {
		t.Fatalf("map type = %d, want %d", got, wantMap.Type)
	}
	if got := BpfMapKeySize(m); got != wantMap.KeySize {
		t.Fatalf("key size = %d, want %d", got, wantMap.KeySize)
	}
	if got := BpfMapValueSize(m); got != wantMap.ValueSize {
		t.Fatalf("value size = %d, want %d", got, wantMap.ValueSize)
	}
	if got := BpfMapMaxEntries(m); got != wantMap.MaxEntries {
		t.Fatalf("max entries = %d, want %d", got, wantMap.MaxEntries)
	}
	if got := BpfMapMapFlags(m); got != wantMap.MapFlags {
		t.Fatalf("map flags = %d, want %d", got, wantMap.MapFlags)
	}
	if got := BpfMapBtfKeyTypeID(m); got != wantMap.BtfKeyTypeID {
		t.Fatalf("btf key type id = %d, want %d", got, wantMap.BtfKeyTypeID)
	}
	if got := BpfMapBtfValueTypeID(m); got != wantMap.BtfValueTypeID {
		t.Fatalf("btf value type id = %d, want %d", got, wantMap.BtfValueTypeID)
	}
	if got := BpfMapPinPath(m); got != wantMap.PinPath {
		t.Fatalf("pin path = %q, want %q", got, wantMap.PinPath)
	}
	if got := BpfMapNumaNode(m); got != wantMap.NumaNode {
		t.Fatalf("numa node = %d, want %d", got, wantMap.NumaNode)
	}
	if got := BpfMapMapExtra(m); got != wantMap.MapExtra {
		t.Fatalf("map extra = %d, want %d", got, wantMap.MapExtra)
	}
	if BpfObjectNextMap(obj, m) != nil {
		t.Fatal("extra map in object")
	}
	if BpfObjectFindMapByName(obj, wantMap.Name) != m {
		t.Fatal("FindMapByName did not return the map")
	}

	p := BpfObjectNextProgram(obj, nil)
	if p == nil {
		t.Fatal("no program in object")
	}
	wantProg := f.Programs[0]
	if got := BpfProgramName(p); got != wantProg.Name {
		t.Fatalf("program name = %q, want %q", got, wantProg.Name)
	}
	if got := uint32(BpfProgramTypeOf(p)); got != wantProg.Type {
		t.Fatalf("program type = %d, want %d", got, wantProg.Type)
	}
	if got := uint32(BpfProgramExpectedAttachType(p)); got != wantProg.ExpectedAttachType {
		t.Fatalf("expected attach type = %d, want %d", got, wantProg.ExpectedAttachType)
	}
	if got := BpfProgramSectionName(p); got != wantProg.Section {
		t.Fatalf("section = %q, want %q", got, wantProg.Section)
	}
	if got := BpfProgramInsnCnt(p); got != wantProg.InsnCnt {
		t.Fatalf("insn count = %d, want %d", got, wantProg.InsnCnt)
	}
	if BpfObjectNextProgram(obj, p) != nil {
		t.Fatal("extra program in object")
	}
	if BpfObjectFindProgramByName(obj, wantProg.Name) != p {
		t.Fatal("FindProgramByName did not return the program")
	}
	checkOpenBTF(t, obj, f)
}

// checkOpenBTF compares the whole object BTF after open with libbpf's.
func checkOpenBTF(t *testing.T, obj *BpfObject, f openFixture) {
	t.Helper()

	if f.BTF == "" {
		t.Fatal("fixture has no BTF")
	}
	if got := hex.EncodeToString(obj.btf.Raw()); got != f.BTF {
		t.Errorf("BTF after open:\n got %s\nwant %s", got, f.BTF)
	}
}

func TestBpfObjectLoad(t *testing.T) {
	f := loadLoadFixture(t)
	runningKernel := kernelRelease(t)
	exactLengths := f.Kernel == runningKernel
	if !exactLengths {
		t.Logf("fixture kernel %s, running %s: comparing kernel-independent fields only", f.Kernel, runningKernel)
	}

	obj, err := BpfObjectOpenFile("../testdata/progs/kprobe.bpf.o", nil)
	if err != nil {
		t.Fatalf("BpfObjectOpenFile: %v", err)
	}
	if err := BpfObjectLoad(obj); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("bpf() not permitted: %v", err)
		}
		t.Fatalf("BpfObjectLoad: %v", err)
	}
	defer BpfObjectClose(obj)

	if got := BpfObjectName(obj); got != f.ObjectName {
		t.Fatalf("object name = %q, want %q", got, f.ObjectName)
	}
	if len(f.Maps) != 1 || len(f.Programs) != 1 {
		t.Fatalf("fixture has %d maps and %d programs", len(f.Maps), len(f.Programs))
	}

	m := BpfObjectNextMap(obj, nil)
	if m == nil || BpfMapFD(m) < 0 {
		t.Fatalf("map fd = %d", BpfMapFD(m))
	}
	wantMap := f.Maps[0]
	mi, err := sys.MapInfoByFD(BpfMapFD(m))
	if err != nil {
		t.Fatalf("MapInfoByFD: %v", err)
	}
	if mi.Name != wantMap.Name || mi.Type != wantMap.Type {
		t.Fatalf("map info = %+v, want name %q type %d", mi, wantMap.Name, wantMap.Type)
	}
	if mi.KeySize != wantMap.KeySize || mi.ValueSize != wantMap.ValueSize ||
		mi.MaxEntries != wantMap.MaxEntries || mi.MapFlags != wantMap.MapFlags {
		t.Fatalf("map geometry = %+v, want %+v", mi, wantMap)
	}
	if mi.BtfKeyTypeID != wantMap.BtfKeyTypeID || mi.BtfValueTypeID != wantMap.BtfValueTypeID {
		t.Fatalf("map BTF ids = %d/%d, want %d/%d",
			mi.BtfKeyTypeID, mi.BtfValueTypeID, wantMap.BtfKeyTypeID, wantMap.BtfValueTypeID)
	}
	if mi.ID == 0 {
		t.Fatal("map id = 0")
	}

	p := BpfObjectNextProgram(obj, nil)
	if p == nil || BpfProgramFD(p) < 0 {
		t.Fatalf("program fd = %d", BpfProgramFD(p))
	}
	wantProg := f.Programs[0]
	if got := BpfProgramSectionName(p); got != wantProg.Section {
		t.Fatalf("section = %q, want %q", got, wantProg.Section)
	}
	if got := BpfProgramInsnCnt(p); got != wantProg.InsnCnt {
		t.Fatalf("insn count = %d, want %d", got, wantProg.InsnCnt)
	}
	pi, err := sys.ProgInfoByFD(BpfProgramFD(p))
	if err != nil {
		t.Fatalf("ProgInfoByFD: %v", err)
	}
	if pi.Name != wantProg.Name || pi.Type != wantProg.Type {
		t.Fatalf("program info = %+v, want name %q type %d", pi, wantProg.Name, wantProg.Type)
	}
	xlated := int(pi.XlatedProgLen / 8)
	if exactLengths && xlated != wantProg.XlatedInsnCnt {
		t.Fatalf("xlated insn count = %d, want %d", xlated, wantProg.XlatedInsnCnt)
	}
	if xlated == 0 {
		t.Fatal("xlated insn count = 0")
	}
	if exactLengths && pi.JitedProgLen != wantProg.JitedProgLen {
		t.Fatalf("jited length = %d, want %d", pi.JitedProgLen, wantProg.JitedProgLen)
	}
	if pi.JitedProgLen == 0 {
		t.Fatal("jited length = 0")
	}
	if pi.ID == 0 {
		t.Fatal("program id = 0")
	}

	if err := BpfObjectLoad(obj); err == nil {
		t.Fatal("second load succeeded")
	}
}

func TestBpfObjectOpenMem(t *testing.T) {
	data, err := os.ReadFile("../testdata/progs/kprobe.bpf.o")
	if err != nil {
		t.Fatalf("read object: %v", err)
	}
	name := "kprobe"
	obj, err := BpfObjectOpenMem(data, &BpfObjectOpenOpts{ObjectName: &name})
	if err != nil {
		t.Fatalf("BpfObjectOpenMem: %v", err)
	}
	defer BpfObjectClose(obj)

	if got := BpfObjectName(obj); got != name {
		t.Fatalf("object name = %q, want %q", got, name)
	}
}

func TestBpfObjectOpenMissing(t *testing.T) {
	_, err := BpfObjectOpenFile("../testdata/progs/missing.bpf.o", nil)
	if !errors.Is(err, unix.ENOENT) {
		t.Fatalf("got %v, want ENOENT", err)
	}
}

func TestBpfObjectOpenInvalid(t *testing.T) {
	_, err := BpfObjectOpenMem([]byte{1, 2, 3}, nil)
	if !errors.Is(err, unix.EINVAL) {
		t.Fatalf("got %v, want EINVAL", err)
	}

	bad := NewBpfObjectOpenOpts()
	bad.Sz = 1
	_, err = BpfObjectOpenFile("../testdata/progs/kprobe.bpf.o", bad)
	if !errors.Is(err, unix.EINVAL) {
		t.Fatalf("got %v, want EINVAL for bad opts", err)
	}
}

// TestOpenMapsPointAtObject opens every BPF object in testdata/progs, from
// the file and from memory, and checks that each of its maps, the .maps
// definitions as well as the internal data and .kconfig maps, points at the
// object that opened it, so its created state follows that object's load.
// No map counts as created after the open, and the maps keep their object
// and have no descriptor after the close. Every object must open, so an
// open regression fails the test instead of reducing its coverage.
func TestOpenMapsPointAtObject(t *testing.T) {
	paths, err := filepath.Glob(progsDir + "/*.bpf.o")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no objects in %s: %v", progsDir, err)
	}

	maps := 0
	for _, path := range paths {
		name := filepath.Base(path)
		// These are linker inputs: their .extern or .maps extern
		// declarations are resolved by BpfLinker and cannot be opened on
		// their own. The linker tests cover them, and the pair
		// link_arena_bss_use.bpf.o and link_arena_bss_def.bpf.o, an
		// extern __arena variable and its definition without an ARENA
		// map, which TestBpfLinkerArenaBssSectionMismatch links.
		// link_arena_ptr_b.bpf.o uses the ARENA map of
		// link_arena_ptr_a.bpf.o, which TestBpfLinkerArenaStaticPtrOracle
		// links it with.
		// sec_manual_struct_ops.bpf.o has a MANUAL struct_ops program,
		// which the open refuses; TestOpenManualStructOps covers it.
		// struct_ops_bad_prog.bpf.o points a struct_ops member at an XDP
		// program, which the open refuses too; TestStructOpsOpenOracle
		// covers it. The open refuses arena_no_map.bpf.o,
		// arena_two_maps.bpf.o, arena_bad_reloc.bpf.o,
		// arena_bss_no_map.bpf.o and arena_bss_bad_reloc.bpf.o for their
		// ARENA maps; TestArenaOpenErrors covers them, and arena_ptr_bad_reloc.bpf.o
		// for its pointer outside the arena; TestArenaPtrOpenBadReloc covers
		// it. The open refuses each
		// map_in_map_err_*.bpf.o and map_attrs_err_*.bpf.o for its map
		// definition; TestMapInMapOpenErrors and TestMapAttrsErrorsOracle
		// cover them. It refuses each map_slots_err_*.bpf.o for its map
		// definition or slot initializer, except prog_sec, which opens as
		// built; TestMapInMapOpenErrors and TestMapSlotsProgramOfOtherSection
		// cover them.
		if strings.HasPrefix(name, "map_in_map_err_") || strings.HasPrefix(name, "map_attrs_err_") ||
			(strings.HasPrefix(name, "map_slots_err_") && name != "map_slots_err_prog_sec.bpf.o") {
			continue
		}
		switch name {
		case "link_extern_a.bpf.o", "link_extern_weak.bpf.o", "link_map_extern.bpf.o",
			"sec_manual_struct_ops.bpf.o", "struct_ops_bad_prog.bpf.o",
			"arena_no_map.bpf.o", "arena_two_maps.bpf.o", "arena_bad_reloc.bpf.o",
			"arena_ptr_bad_reloc.bpf.o", "arena_bss_no_map.bpf.o", "arena_bss_bad_reloc.bpf.o",
			"link_arena_bss_use.bpf.o", "link_arena_bss_def.bpf.o", "link_arena_ptr_b.bpf.o":
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		fileObj, err := BpfObjectOpenFile(path, nil)
		if err != nil {
			t.Fatalf("%s does not open: %v", name, err)
		}
		memObj, err := BpfObjectOpenMem(data, nil)
		if err != nil {
			t.Fatalf("%s opens from the file but not from memory: %v", name, err)
		}
		maps += checkMapsPointAtObject(t, name+" file", fileObj)
		maps += checkMapsPointAtObject(t, name+" memory", memObj)
	}
	if maps == 0 {
		t.Fatal("no object had a map")
	}
}

// checkMapsPointAtObject checks the maps of the opened obj before and after
// closing it, and returns how many it checked.
func checkMapsPointAtObject(t *testing.T, what string, obj *BpfObject) int {
	t.Helper()

	maps := slices.Clone(obj.maps)
	for _, m := range maps {
		if m.obj != obj {
			t.Errorf("%s: map %s points at %p, want its object %p", what, BpfMapName(m), m.obj, obj)
		}
		if mapIsCreated(m) {
			t.Errorf("%s: map %s is created before the load", what, BpfMapName(m))
		}
	}
	BpfObjectClose(obj)
	for _, m := range maps {
		if m.obj != obj || BpfMapFD(m) != -1 {
			t.Errorf("%s: map %s after close: object %p, fd %d, want %p and -1", what, BpfMapName(m), m.obj, BpfMapFD(m), obj)
		}
	}
	return len(maps)
}
