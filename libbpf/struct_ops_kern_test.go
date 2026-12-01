// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// The stand-in kernel's struct gobpfgo_ops sits at byte 16 of its value
// type, bpf_struct_ops_gobpfgo_ops, 56 bytes long; run, the member at index
// 1, is at byte 8 of the struct, val at 16 and tag at 20.
const (
	targetValueSize = 56
	targetDataOff   = 16
	targetRunIdx    = 1
	targetRunOff    = targetDataOff + 8
	targetValOff    = targetDataOff + 16
	targetTagOff    = targetDataOff + 20
)

// structOpsCasesObject opens struct_ops_cases.bpf.o with the BTF of
// struct_ops_target.bpf.o as its kernel's vmlinux BTF and no modules, and
// leaves only the struct_ops maps named in maps to be created.
func structOpsCasesObject(t *testing.T, maps ...string) *BpfObject {
	t.Helper()

	obj := openProg(t, "struct_ops_cases.bpf.o")
	obj.btfVmlinux = objectBTF(t, "struct_ops_target.bpf.o")
	obj.btfModulesLoaded = true
	for _, m := range obj.maps {
		m.autocreate = slices.Contains(maps, m.name)
	}
	return obj
}

// targetTypeID returns the id of the struct name in spec.
func targetTypeID(t *testing.T, spec *btf.Spec, name string) uint32 {
	t.Helper()

	id := findByNameKind(spec, 1, name, btf.KindStruct)
	if id == 0 {
		t.Fatalf("no struct %s", name)
	}
	return id
}

// TestInitKernStructOps builds the kernel value of cases_ok against the
// stand-in kernel: the map takes the kernel value type and size, run, val
// and tag land at the kernel's offsets, the members the kernel lacks and
// the NULL other are left out, and cases_run gets the kernel struct and
// run's index as its attach type and its descriptor's offset recorded.
func TestInitKernStructOps(t *testing.T) {
	obj := structOpsCasesObject(t, "cases_ok")
	if err := initKernStructOpsMaps(obj); err != nil {
		t.Fatalf("initKernStructOpsMaps: %v", err)
	}

	m := BpfObjectFindMapByName(obj, "cases_ok")
	if want := targetTypeID(t, obj.btfVmlinux, "bpf_struct_ops_gobpfgo_ops"); m.btfVmlinuxValueTypeID != want {
		t.Errorf("value type %d, want %d", m.btfVmlinuxValueTypeID, want)
	}
	if BpfMapValueSize(m) != targetValueSize || m.modBTFFD != -1 {
		t.Errorf("value size %d and module BTF %d, want %d and -1", BpfMapValueSize(m), m.modBTFFD, targetValueSize)
	}
	want := make([]byte, targetValueSize)
	binary.NativeEndian.PutUint32(want[targetValOff:], 7)
	copy(want[targetTagOff:], "abc")
	if !bytes.Equal(m.stOps.kernVData, want) {
		t.Errorf("kernel value\n got %x\nwant %x", m.stOps.kernVData, want)
	}

	run := findProgram(t, obj, "cases_run")
	if want := targetTypeID(t, obj.btfVmlinux, "gobpfgo_ops"); run.attachBTFID != want || run.expectedAttachType != targetRunIdx {
		t.Errorf("cases_run attach type %d member %d, want %d and %d", run.attachBTFID, run.expectedAttachType, want, targetRunIdx)
	}
	if off := m.stOps.kernFuncOff[0]; off != targetRunOff {
		t.Errorf("run's descriptor offset %d, want %d", off, targetRunOff)
	}
}

// TestInitKernStructOpsRefused checks every way the kernel value cannot be
// built, against the stand-in kernel, with libbpf's errno and message: a
// member the kernel lacks that is set, by value or with a program,
// bitfields on either side, another kind or size than the kernel's member,
// a function pointer the kernel declares as a data pointer, missing kernel
// types, and a program reused for another member or another struct.
func TestInitKernStructOpsRefused(t *testing.T) {
	for _, tc := range []struct {
		maps  []string
		errno unix.Errno
		log   string
	}{
		{[]string{"cases_extra"}, unix.ENOTSUP, "cases_extra: Cannot find member gobpfgo_extra in kernel BTF"},
		{[]string{"cases_cb_set"}, unix.ENOTSUP, "cases_cb_set: Cannot find member gobpfgo_cb in kernel BTF"},
		{[]string{"cases_local_bf"}, unix.ENOTSUP, "local bitfield val is not supported"},
		{[]string{"cases_kern_bf"}, unix.ENOTSUP, "cases_kern_bf: bitfield bits is not supported"},
		{[]string{"cases_kind"}, unix.ENOTSUP, "Unmatched member type val 3 != 1(kernel)"},
		{[]string{"cases_size"}, unix.ENOTSUP, "Error in size of member val: 8 != 4(kernel)"},
		{[]string{"cases_data"}, unix.ENOTSUP, "kernel member data is not a func ptr"},
		{[]string{"cases_novalue"}, unix.ESRCH, "struct bpf_struct_ops_gobpfgo_novalue_ops is not found in kernel BTF"},
		{[]string{"cases_notype"}, unix.ENOENT, "struct gobpfgo_notype_ops is not found in kernel BTF"},
		{[]string{"cases_nodata"}, unix.EINVAL, "struct gobpfgo_nodata_ops data is not found in struct bpf_struct_ops_gobpfgo_nodata_ops"},
		{[]string{"cases_ok", "cases_reuse_member"}, unix.EINVAL, "expected_attach_type 1 != kern_member_idx 4"},
		{[]string{"cases_ok", "cases_reuse_type"}, unix.EINVAL, "invalid reuse of prog cases_run in sec struct_ops/cases_run with type 27: attach_btf_id"},
	} {
		t.Run(strings.Join(tc.maps, "+"), func(t *testing.T) {
			obj := structOpsCasesObject(t, tc.maps...)
			checkStructOpsLoadError(t, initKernStructOpsMaps(obj), tc.errno, tc.log)
		})
	}
}

// TestInitKernStructOpsNotStructOpsProgram checks that a function pointer
// member must refer to a struct_ops program: one retyped after the open,
// or bytes without a program, fail with ENOTSUP.
func TestInitKernStructOpsNotStructOpsProgram(t *testing.T) {
	t.Run("retyped program", func(t *testing.T) {
		obj := structOpsCasesObject(t, "cases_ok")
		if err := BpfProgramSetType(findProgram(t, obj, "cases_run"), BPF_PROG_TYPE_XDP); err != nil {
			t.Fatalf("BpfProgramSetType: %v", err)
		}
		checkStructOpsLoadError(t, initKernStructOpsMaps(obj), unix.ENOTSUP, "member run is not a struct_ops program")
	})
	t.Run("bytes without a program", func(t *testing.T) {
		obj := structOpsCasesObject(t, "cases_ok")
		value := BpfMapInitialValue(BpfObjectFindMapByName(obj, "cases_ok"))
		value[len(value)-8] = 1 // other, the last member
		checkStructOpsLoadError(t, initKernStructOpsMaps(obj), unix.ENOTSUP, "member other is not a struct_ops program")
	})
}

// checkStructOpsLoadError requires err to be a load error with errno and
// log in its message.
func checkStructOpsLoadError(t *testing.T, err error, errno unix.Errno, log string) {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_object__load" || e.Errno != errno || !strings.Contains(e.Log, log) {
		t.Errorf("error = %#v, want %v with %q", err, errno, log)
	}
}

// TestInitKernStructOpsModule finds the struct_ops types in a module when
// vmlinux lacks them: the map and the program take the module's BTF
// descriptor, and the map's creation passes it with
// BPF_F_VTYPE_BTF_OBJ_FD.
func TestInitKernStructOpsModule(t *testing.T) {
	obj := structOpsCasesObject(t, "cases_ok")
	obj.btfVmlinux = kernelBTF(t)
	obj.btfModules = []moduleBTF{{spec: objectBTF(t, "struct_ops_target.bpf.o"), name: "mod_a", id: 100, fd: fdModA}}
	t.Cleanup(func() { obj.btfModules = nil })
	if err := initKernStructOpsMaps(obj); err != nil {
		t.Fatalf("initKernStructOpsMaps: %v", err)
	}

	m := BpfObjectFindMapByName(obj, "cases_ok")
	run := findProgram(t, obj, "cases_run")
	if m.modBTFFD != fdModA || run.attachBTFObjFD != fdModA {
		t.Errorf("map module BTF %d, program attach BTF object %d, want %d", m.modBTFFD, run.attachBTFObjFD, fdModA)
	}
	attr := &sys.MapCreateAttr{MapType: uint32(BPF_MAP_TYPE_STRUCT_OPS), BtfValueTypeID: m.btfValueTypeID}
	setStructOpsCreateAttr(attr, m)
	if attr.ValueTypeBtfObjFD != fdModA || attr.MapFlags != BPF_F_VTYPE_BTF_OBJ_FD ||
		attr.BtfVmlinuxValueTypeID != m.btfVmlinuxValueTypeID || attr.BtfValueTypeID != 0 {
		t.Errorf("create attributes %+v, want the module's descriptor and value type", attr)
	}
}

// TestStructOpsCreateAttrVmlinux checks the creation attributes of a map
// whose kernel value type is in vmlinux: the value type id, no module and
// no BTF value type id.
func TestStructOpsCreateAttrVmlinux(t *testing.T) {
	obj := structOpsCasesObject(t, "cases_ok")
	if err := initKernStructOpsMaps(obj); err != nil {
		t.Fatalf("initKernStructOpsMaps: %v", err)
	}
	m := BpfObjectFindMapByName(obj, "cases_ok")
	attr := &sys.MapCreateAttr{MapType: uint32(BPF_MAP_TYPE_STRUCT_OPS), MapFlags: BPF_F_LINK, BtfValueTypeID: m.btfValueTypeID}
	setStructOpsCreateAttr(attr, m)
	if attr.ValueTypeBtfObjFD != 0 || attr.MapFlags != BPF_F_LINK ||
		attr.BtfVmlinuxValueTypeID != m.btfVmlinuxValueTypeID || attr.BtfValueTypeID != 0 {
		t.Errorf("create attributes %+v, want the vmlinux value type only", attr)
	}
}

// TestPrepareStructOps writes the loaded programs' descriptors into the
// kernel value and refuses a MANUAL program that is not loaded.
func TestPrepareStructOps(t *testing.T) {
	obj := structOpsCasesObject(t, "cases_ok")
	if err := initKernStructOpsMaps(obj); err != nil {
		t.Fatalf("initKernStructOpsMaps: %v", err)
	}
	run := findProgram(t, obj, "cases_run")
	m := BpfObjectFindMapByName(obj, "cases_ok")

	run.fd = fakeLoadedFD
	err := prepareStructOps(obj)
	run.fd = -1
	if err != nil {
		t.Fatalf("prepareStructOps: %v", err)
	}
	if got := binary.NativeEndian.Uint64(m.stOps.kernVData[targetRunOff:]); got != fakeLoadedFD {
		t.Errorf("run's slot = %d, want descriptor %d", got, fakeLoadedFD)
	}

	run.loadStrategy = BPF_PROG_LOAD_STRATEGY_MANUAL
	checkStructOpsLoadError(t, prepareStructOps(obj), unix.EINVAL, "map 'cases_ok': struct_ops member prog 'cases_run' is MANUAL but not loaded")
}

// TestAdjustStructOpsAutoload checks which struct_ops programs the load
// loads: one a created map refers to, even if it was turned off, and not
// one only maps the load does not create refer to; a MANUAL program and a
// program no map refers to keep their load strategy.
func TestAdjustStructOpsAutoload(t *testing.T) {
	obj := openProg(t, "struct_ops.bpf.o")
	ssthresh := findProgram(t, obj, "gobpfgo_ssthresh")
	if err := BpfProgramSetAutoload(ssthresh, false); err != nil {
		t.Fatalf("BpfProgramSetAutoload: %v", err)
	}
	if err := BpfProgramSetLoadStrategy(findProgram(t, obj, "gobpfgo_init"), BPF_PROG_LOAD_STRATEGY_MANUAL); err != nil {
		t.Fatalf("BpfProgramSetLoadStrategy: %v", err)
	}
	adjustStructOpsAutoload(obj)
	for name, want := range map[string]BpfProgLoadStrategy{
		"gobpfgo_ssthresh":       BPF_PROG_LOAD_STRATEGY_AUTO,
		"gobpfgo_cong_avoid":     BPF_PROG_LOAD_STRATEGY_AUTO,
		"gobpfgo_undo_cwnd":      BPF_PROG_LOAD_STRATEGY_AUTO,
		"gobpfgo_init":           BPF_PROG_LOAD_STRATEGY_MANUAL,
		"gobpfgo_cong_avoid_off": BPF_PROG_LOAD_STRATEGY_DISABLED,
	} {
		if got := BpfProgramLoadStrategy(findProgram(t, obj, name)); got != want {
			t.Errorf("%s: load strategy %d, want %d", name, got, want)
		}
	}

	unreferenced := openProg(t, "sec_def.bpf.o")
	before := programStrategies(unreferenced)
	adjustStructOpsAutoload(unreferenced)
	if after := programStrategies(unreferenced); !slices.Equal(before, after) {
		t.Errorf("load strategies without struct_ops maps changed from %v to %v", before, after)
	}
}

// programStrategies returns the load strategy of every program of obj.
func programStrategies(obj *BpfObject) []BpfProgLoadStrategy {
	var strategies []BpfProgLoadStrategy
	for _, p := range obj.programs {
		strategies = append(strategies, p.loadStrategy)
	}
	return strategies
}

// TestObjNeedsVmlinuxBTF checks when the load reads the kernel BTF: for a
// struct_ops map, for a program of a kernel BTF type that is not DISABLED,
// for CO-RE relocations unless BtfCustomPath names their target, and not for
// an object with none of them.
func TestObjNeedsVmlinuxBTF(t *testing.T) {
	if !objNeedsVmlinuxBTF(openProg(t, "struct_ops.bpf.o")) {
		t.Error("an object with struct_ops maps does not need the kernel BTF")
	}
	if objNeedsVmlinuxBTF(openProg(t, "kprobe.bpf.o")) {
		t.Error("a kprobe object needs the kernel BTF")
	}

	core := openProg(t, "core.bpf.o")
	if !objNeedsVmlinuxBTF(core) {
		t.Error("an object with CO-RE relocations does not need the kernel BTF")
	}
	custom := "/nonexistent/target.btf"
	core.btfCustomPath = &custom
	if objNeedsVmlinuxBTF(core) {
		t.Error("an object with CO-RE relocations and a BtfCustomPath needs the kernel BTF")
	}

	fentry := openProg(t, "fentry.bpf.o")
	if !objNeedsVmlinuxBTF(fentry) {
		t.Error("an fentry object does not need the kernel BTF")
	}
	for _, p := range fentry.programs {
		p.loadStrategy = BPF_PROG_LOAD_STRATEGY_DISABLED
	}
	if objNeedsVmlinuxBTF(fentry) {
		t.Error("an fentry object whose programs are DISABLED needs the kernel BTF")
	}
}
