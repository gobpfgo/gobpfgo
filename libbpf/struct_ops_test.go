// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The struct_ops fixtures and the oracle files libbpf's results are in.
var structOpsFixtures = []struct {
	object, fixture string
}{
	{"struct_ops.bpf.o", "struct-ops.json"},
	{"struct_ops_link.bpf.o", "struct-ops-link.json"},
	{"struct_ops_missing.bpf.o", "struct-ops-missing.json"},
	{"struct_ops_bad_prog.bpf.o", "struct-ops-bad-prog.json"},
	{"struct_ops_cases.bpf.o", "struct-ops-cases.json"},
}

// structOpsFixture is the struct-ops scenario fixture: what libbpf makes of
// a struct_ops object after open, or the open errno; the load errno; and
// after a successful load the maps, the programs and the attach of every
// struct_ops map. Kernel is the release the fixture was generated on.
type structOpsFixture struct {
	Kernel         string                    `json:"kernel"`
	Object         string                    `json:"object"`
	OpenErrno      int32                     `json:"open_errno"`
	Maps           []structOpsFixtureMap     `json:"maps"`
	Programs       []structOpsFixtureProgram `json:"programs"`
	LoadErrno      int32                     `json:"load_errno"`
	LoadedMaps     []structOpsLoadedMap      `json:"loaded_maps"`
	LoadedPrograms []structOpsLoadedProgram  `json:"loaded_programs"`
	Attach         []structOpsAttach         `json:"attach"`
}

// structOpsFixtureMap is a map after open. Funcs and Image are set for a
// struct_ops map: the program of each function pointer member of the local
// struct, "" for none, and the local value with those members zeroed.
type structOpsFixtureMap struct {
	Name           string             `json:"name"`
	Type           uint32             `json:"type"`
	KeySize        uint32             `json:"key_size"`
	ValueSize      uint32             `json:"value_size"`
	MaxEntries     uint32             `json:"max_entries"`
	MapFlags       uint32             `json:"map_flags"`
	BtfKeyTypeID   uint32             `json:"btf_key_type_id"`
	BtfValueTypeID uint32             `json:"btf_value_type_id"`
	Autocreate     bool               `json:"autocreate"`
	Internal       bool               `json:"internal"`
	ValueType      string             `json:"value_type"`
	Funcs          []structOpsFuncPtr `json:"funcs"`
	Image          string             `json:"image"`
}

// structOpsFuncPtr is a function pointer member and its program.
type structOpsFuncPtr struct {
	Member string `json:"member"`
	Prog   string `json:"prog"`
}

// structOpsFixtureProgram is a program's type and load settings.
type structOpsFixtureProgram struct {
	Name               string `json:"name"`
	Section            string `json:"section"`
	Type               uint32 `json:"type"`
	ExpectedAttachType uint32 `json:"expected_attach_type"`
	Autoload           bool   `json:"autoload"`
	LoadStrategy       uint32 `json:"load_strategy"`
}

// loadStructOpsFixture reads the struct-ops fixture name from
// testdata/oracle.
func loadStructOpsFixture(t *testing.T, name string) structOpsFixture {
	t.Helper()

	data, err := os.ReadFile("../testdata/oracle/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f structOpsFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse fixture %s: %v", name, err)
	}
	return f
}

// TestStructOpsOpenOracle opens every struct_ops fixture and compares the
// maps and programs with libbpf's after open: each map's definition and
// whether the load creates it, the struct_ops maps' local struct, the
// program of each function pointer member and the local value, and each
// program's type and load settings; or the errno of an open libbpf refuses.
func TestStructOpsOpenOracle(t *testing.T) {
	for _, tc := range structOpsFixtures {
		t.Run(tc.object, func(t *testing.T) {
			want := loadStructOpsFixture(t, tc.fixture)
			obj, err := BpfObjectOpenFile(progsDir+"/"+tc.object, nil)
			if want.OpenErrno != 0 {
				checkOpenErrno(t, obj, err, want.OpenErrno)
				return
			}
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer BpfObjectClose(obj)

			checkStructOpsMaps(t, obj, want.Maps)
			checkStructOpsPrograms(t, obj, want.Programs)
		})
	}
}

// checkOpenErrno requires the open to have failed with errno.
func checkOpenErrno(t *testing.T, obj *BpfObject, err error, errno int32) {
	t.Helper()

	if obj != nil {
		BpfObjectClose(obj)
	}
	if !errors.Is(err, unix.Errno(errno)) {
		t.Fatalf("open error = %v, want errno %d", err, errno)
	}
}

// checkStructOpsMaps compares the maps of obj with libbpf's after open.
func checkStructOpsMaps(t *testing.T, obj *BpfObject, want []structOpsFixtureMap) {
	t.Helper()

	m := BpfObjectNextMap(obj, nil)
	for i, w := range want {
		if m == nil {
			t.Fatalf("object has %d maps, libbpf %d", i, len(want))
		}
		got := structOpsFixtureMap{
			Name: BpfMapName(m), Type: uint32(BpfMapTypeOf(m)), KeySize: BpfMapKeySize(m),
			ValueSize: BpfMapValueSize(m), MaxEntries: BpfMapMaxEntries(m), MapFlags: BpfMapMapFlags(m),
			BtfKeyTypeID: BpfMapBtfKeyTypeID(m), BtfValueTypeID: BpfMapBtfValueTypeID(m),
			Autocreate: m.autocreate, Internal: BpfMapIsInternal(m),
		}
		if m.stOps != nil {
			got.ValueType, got.Funcs, got.Image = localStructOpsValue(t, obj, m)
		}
		if !structOpsMapsEqual(got, w) {
			t.Errorf("map %d:\n got %+v\nwant %+v", i, got, w)
		}
		m = BpfObjectNextMap(obj, m)
	}
	if m != nil {
		t.Errorf("object has more maps than libbpf's %d, next %s", len(want), BpfMapName(m))
	}
}

// structOpsMapsEqual compares two maps after open, their slices included.
func structOpsMapsEqual(a, b structOpsFixtureMap) bool {
	if len(a.Funcs) != len(b.Funcs) {
		return false
	}
	for i := range a.Funcs {
		if a.Funcs[i] != b.Funcs[i] {
			return false
		}
	}
	a.Funcs, b.Funcs = nil, nil
	return a.Name == b.Name && a.Type == b.Type && a.KeySize == b.KeySize && a.ValueSize == b.ValueSize &&
		a.MaxEntries == b.MaxEntries && a.MapFlags == b.MapFlags && a.BtfKeyTypeID == b.BtfKeyTypeID &&
		a.BtfValueTypeID == b.BtfValueTypeID && a.Autocreate == b.Autocreate && a.Internal == b.Internal &&
		a.ValueType == b.ValueType && a.Image == b.Image
}

// localStructOpsValue returns the local struct of the struct_ops map m, the
// program of each of its function pointer members and the hex of the local
// value with those members zeroed, as the oracle prints libbpf's.
func localStructOpsValue(t *testing.T, obj *BpfObject, m *BpfMap) (string, []structOpsFuncPtr, string) {
	t.Helper()

	typ, err := obj.btf.TypeByID(m.stOps.typeID)
	if err != nil {
		t.Fatalf("map %s: %v", m.name, err)
	}
	image := append([]byte(nil), BpfMapInitialValue(m)...)
	funcs := []structOpsFuncPtr{}
	for i, member := range typ.Members {
		if !resolveFuncPtr(obj.btf, member.Type) {
			continue
		}
		f := structOpsFuncPtr{Member: member.Name}
		if p := m.stOps.progs[i]; p != nil {
			f.Prog = BpfProgramName(p)
		}
		funcs = append(funcs, f)
		clear(image[member.Offset/8 : member.Offset/8+8])
	}
	return typ.Name, funcs, hex.EncodeToString(image)
}

// checkStructOpsPrograms compares the programs of obj with libbpf's.
func checkStructOpsPrograms(t *testing.T, obj *BpfObject, want []structOpsFixtureProgram) {
	t.Helper()

	p := BpfObjectNextProgram(obj, nil)
	for i, w := range want {
		if p == nil {
			t.Fatalf("object has %d programs, libbpf %d", i, len(want))
		}
		got := structOpsFixtureProgram{
			Name: BpfProgramName(p), Section: BpfProgramSectionName(p), Type: uint32(BpfProgramTypeOf(p)),
			ExpectedAttachType: uint32(BpfProgramExpectedAttachType(p)), Autoload: BpfProgramAutoload(p),
			LoadStrategy: uint32(BpfProgramLoadStrategy(p)),
		}
		if got != w {
			t.Errorf("program %d = %+v, want %+v", i, got, w)
		}
		p = BpfObjectNextProgram(obj, p)
	}
	if p != nil {
		t.Errorf("object has more programs than libbpf's %d, next %s", len(want), BpfProgramName(p))
	}
}

// TestStructOpsInitialValue checks the local value a struct_ops map exposes:
// the variable's bytes, which the caller can change in place but not
// replace, and which the close releases.
func TestStructOpsInitialValue(t *testing.T) {
	obj, err := BpfObjectOpenFile(progsDir+"/struct_ops.bpf.o", nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	m := BpfObjectFindMapByName(obj, "gobpfgo_cc")
	value := BpfMapInitialValue(m)
	if len(value) != int(BpfMapValueSize(m)) || !strings.HasPrefix(string(value[36:]), "gobpfgo_cc\x00") {
		t.Fatalf("initial value = %x, want the local struct with name gobpfgo_cc", value)
	}
	if err := BpfMapSetInitialValue(m, make([]byte, len(value))); !errors.Is(err, unix.EINVAL) {
		t.Errorf("BpfMapSetInitialValue = %v, want EINVAL", err)
	}
	value[36] = 'G'
	if got := BpfMapInitialValue(m)[36]; got != 'G' {
		t.Errorf("a change to the initial value did not stay: %q", got)
	}
	BpfObjectClose(obj)
	if v := BpfMapInitialValue(m); v != nil {
		t.Errorf("initial value after close = %x, want nil", v)
	}
}

// TestBpfMapAttachStructOpsRefused checks the attach's refusals before it
// reaches the kernel: a nil map, a map that is not struct_ops, and a map
// before the load, which has its placeholder descriptor, so it passes the
// descriptor check as in libbpf, but no kernel value: the empty value write
// is refused with EINVAL before the system call, where libbpf passes NULL
// to the kernel.
func TestBpfMapAttachStructOpsRefused(t *testing.T) {
	obj := openProg(t, "struct_ops.bpf.o")
	for _, tc := range []struct {
		name string
		m    *BpfMap
		log  string
	}{
		{"nil", nil, ""},
		{"bss", BpfObjectFindMapByName(obj, ".bss"), "can't attach non-struct_ops map"},
		{"before load", BpfObjectFindMapByName(obj, "gobpfgo_cc"), "failed to update the struct_ops value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link, err := BpfMapAttachStructOps(tc.m)
			var e *Error
			if link != nil || !errors.As(err, &e) || e.Errno != unix.EINVAL || e.Op != "bpf_map__attach_struct_ops" ||
				!strings.Contains(e.Log, tc.log) {
				t.Errorf("BpfMapAttachStructOps = %v, %#v, want EINVAL with %q", link, err, tc.log)
			}
		})
	}
}

// TestStructOpsRelocRefused patches the first relocation of struct_ops.bpf.o's
// .rel.struct_ops section to other offsets of the section and checks the
// open's refusal: no map there, an offset inside a member, and a member
// that is not a function pointer.
func TestStructOpsRelocRefused(t *testing.T) {
	data, err := os.ReadFile(progsDir + "/struct_ops.bpf.o")
	if err != nil {
		t.Fatalf("read object: %v", err)
	}
	for _, tc := range []struct {
		name   string
		offset uint64
		errno  unix.Errno
		log    string
	}{
		{"past the maps", 0x200, unix.EINVAL, "cannot find map at rel->r_offset 512"},
		{"inside a member", 4, unix.EINVAL, "cannot find member at moff 4"},
		{"data member", 32, unix.EINVAL, "cannot relocate non func ptr flags"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patched := patchRelocOffset(t, data, ".rel.struct_ops", 0, tc.offset)
			obj, err := BpfObjectOpenMem(patched, nil)
			if obj != nil {
				BpfObjectClose(obj)
			}
			var e *Error
			if !errors.As(err, &e) || e.Errno != tc.errno || !strings.Contains(e.Log, tc.log) {
				t.Errorf("open = %#v, want %v with %q", err, tc.errno, tc.log)
			}
		})
	}
}

// patchRelocOffset returns a copy of the ELF object data whose relocation
// entry of the SHT_REL section name has r_offset offset.
func patchRelocOffset(t *testing.T, data []byte, name string, entry int, offset uint64) []byte {
	t.Helper()

	f, err := elf.NewFile(strings.NewReader(string(data)))
	if err != nil {
		t.Fatalf("parse ELF: %v", err)
	}
	sec := f.Section(name)
	if sec == nil || sec.Type != elf.SHT_REL {
		t.Fatalf("no SHT_REL section %s", name)
	}
	patched := append([]byte(nil), data...)
	binary.LittleEndian.PutUint64(patched[sec.Offset+uint64(entry)*16:], offset)
	return patched
}
