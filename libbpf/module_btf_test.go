// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// testModule is one module of a fake registry: its name, the descriptor it
// pretends to have and its functions.
type testModule struct {
	name  string
	fd    int
	funcs []string
}

// fakeRegistry gives obj a synthetic vmlinux BTF with the functions
// vmlinuxFuncs and a loaded module registry with mods, in order, so the
// attach target lookups run without asking the kernel. A release of the
// registry closes the modules' descriptors, so they must be ones no process
// has open, such as fdModA.
func fakeRegistry(t *testing.T, obj *BpfObject, vmlinuxFuncs []string, mods ...testModule) {
	t.Helper()

	obj.btfVmlinux = kernelBTF(t, funcDecls(vmlinuxFuncs)...)
	obj.btfModulesLoaded = true
	obj.btfModules = nil
	for i, mod := range mods {
		spec := splitModuleBTF(t, obj.btfVmlinux, funcDecls(mod.funcs)...)
		obj.btfModules = append(obj.btfModules, moduleBTF{spec: spec, name: mod.name, id: uint32(100 + i), fd: mod.fd})
	}
	t.Cleanup(func() { obj.btfModules = nil })
}

func funcDecls(names []string) []kernelDecl {
	decls := make([]kernelDecl, len(names))
	for i, name := range names {
		decls[i] = funcDecl(name)
	}
	return decls
}

// funcID returns the id of the FUNC name in spec, searching from id 1, and
// fails the test when spec has none.
func funcID(t *testing.T, spec *btf.Spec, name string) uint32 {
	t.Helper()

	id := findByNameKind(spec, 1, name, btf.KindFunc)
	if id == 0 {
		t.Fatalf("no FUNC %s", name)
	}
	return id
}

// The descriptors of the fake registry's modules. No process has them open,
// so a test that releases the registry closes nothing.
const (
	fdModA  = fakeLoadedFD + 71
	fdModAB = fakeLoadedFD + 72
	fdOther = fakeLoadedFD + 73
)

// The modules of the fake registry the lookup tests use. mod_a is a prefix
// of mod_ab, and both define dup.
var (
	testModA  = testModule{name: "mod_a", fd: fdModA, funcs: []string{"a_func", "dup", "bpf_lsm_mod_hook"}}
	testModAB = testModule{name: "mod_ab", fd: fdModAB, funcs: []string{"ab_func", "dup"}}
	testOther = testModule{name: "other", fd: fdOther, funcs: []string{"o_func"}}
)

// TestFindKernelBTFID checks the target forms and the search order of the
// kernel attach target lookup against a fake registry: vmlinux first for a
// target without a module or with a prefix of "vmlinux", then the modules in
// registry order, every module for a bare name and those whose name starts
// with the target's module otherwise, each from id 1, so through the
// vmlinux base types first. A miss everywhere is ESRCH, an overlong name
// ENAMETOOLONG, and void is found with id 0.
func TestFindKernelBTFID(t *testing.T) {
	obj := &BpfObject{}
	fakeRegistry(t, obj, []string{"vm_func", "shared"}, testModA, testModAB, testOther)
	modA, modAB := obj.btfModules[0].spec, obj.btfModules[1].spec
	vmFunc := funcID(t, obj.btfVmlinux, "vm_func")
	shared := funcID(t, obj.btfVmlinux, "shared")
	long := strings.Repeat("f", btfMaxNameSize)

	tests := []struct {
		target     string
		attachType BpfAttachType
		fd         int
		id         uint32
		err        error
	}{
		{"vm_func", BPF_TRACE_FENTRY, 0, vmFunc, nil},
		{"vmlinux:vm_func", BPF_TRACE_FENTRY, 0, vmFunc, nil},
		{"vm:vm_func", BPF_TRACE_FENTRY, 0, vmFunc, nil},
		{":vm_func", BPF_TRACE_FENTRY, 0, vmFunc, nil},
		{"shared", BPF_TRACE_FEXIT, 0, shared, nil},
		{"a_func", BPF_TRACE_FENTRY, fdModA, funcID(t, modA, "a_func"), nil},
		{"o_func", BPF_MODIFY_RETURN, fdOther, funcID(t, obj.btfModules[2].spec, "o_func"), nil},
		{"mod_a:shared", BPF_TRACE_FENTRY, fdModA, shared, nil},
		{"mod_a:dup", BPF_TRACE_FENTRY, fdModA, funcID(t, modA, "dup"), nil},
		{"mod_ab:dup", BPF_TRACE_FENTRY, fdModAB, funcID(t, modAB, "dup"), nil},
		{"mod:ab_func", BPF_TRACE_FENTRY, fdModAB, funcID(t, modAB, "ab_func"), nil},
		{"mod_a:ab_func", BPF_TRACE_FENTRY, fdModAB, funcID(t, modAB, "ab_func"), nil},
		{"mod_a:mod_hook", BPF_LSM_MAC, fdModA, funcID(t, modA, "bpf_lsm_mod_hook"), nil},
		{"vmlinux:a_func", BPF_TRACE_FENTRY, 0, 0, unix.ESRCH},
		{"other:a_func", BPF_TRACE_FENTRY, 0, 0, unix.ESRCH},
		{"nomod:o_func", BPF_TRACE_FENTRY, 0, 0, unix.ESRCH},
		{"missing", BPF_TRACE_FENTRY, 0, 0, unix.ESRCH},
		{"", BPF_TRACE_FENTRY, 0, 0, unix.ESRCH},
		{long, BPF_TRACE_FENTRY, 0, 0, unix.ENAMETOOLONG},
		{"mod_a:" + long, BPF_TRACE_FENTRY, 0, 0, unix.ENAMETOOLONG},
		{"void", BPF_TRACE_FENTRY, 0, 0, nil},
		{"mod_a:void", BPF_TRACE_FENTRY, 0, 0, nil},
	}
	for _, tt := range tests {
		fd, id, err := findKernelBTFID(obj, tt.target, tt.attachType)
		if tt.err == nil && err != nil || tt.err != nil && !errors.Is(err, tt.err) {
			t.Errorf("%q: error %v, want %v", tt.target, err, tt.err)
			continue
		}
		if fd != tt.fd || id != tt.id {
			t.Errorf("%q: fd %d, id %d; want fd %d, id %d", tt.target, fd, id, tt.fd, tt.id)
		}
	}
}

// TestFindKernelBTFIDNameLimit checks that a prefix and name of 127 bytes,
// which fit libbpf's 128-byte buffer with the NUL, are looked up, and that
// the iterator prefix counts toward the limit.
func TestFindKernelBTFIDNameLimit(t *testing.T) {
	obj := &BpfObject{}
	fakeRegistry(t, obj, nil)

	if _, _, err := findKernelBTFID(obj, strings.Repeat("f", btfMaxNameSize-1), BPF_TRACE_FENTRY); !errors.Is(err, unix.ESRCH) {
		t.Errorf("127-byte name: error %v, want ESRCH", err)
	}
	name := strings.Repeat("i", btfMaxNameSize-len("bpf_iter_"))
	if _, _, err := findKernelBTFID(obj, name, BPF_TRACE_ITER); !errors.Is(err, unix.ENAMETOOLONG) {
		t.Errorf("iterator name of %d bytes with its prefix: error %v, want ENAMETOOLONG", btfMaxNameSize, err)
	}
}

// TestResolveAttachBTFIDModule checks that the load gives a program whose
// section target is in a module that module's descriptor and the
// function's id, a vmlinux target descriptor 0, and that a target no kernel
// BTF has fails with ESRCH and leaves the program unchanged.
func TestResolveAttachBTFIDModule(t *testing.T) {
	obj := &BpfObject{}
	fakeRegistry(t, obj, []string{"vm_func"}, testModA, testModAB)

	tests := []struct {
		section string
		fd      int
		id      uint32
		err     error
	}{
		{"fentry/mod_ab:ab_func", fdModAB, funcID(t, obj.btfModules[1].spec, "ab_func"), nil},
		{"fexit/a_func", fdModA, funcID(t, obj.btfModules[0].spec, "a_func"), nil},
		{"fentry/vm_func", 0, funcID(t, obj.btfVmlinux, "vm_func"), nil},
		{"fentry/gone:a_func", 5, 0, unix.ESRCH},
	}
	for _, tt := range tests {
		def, _ := findSecDef(tt.section)
		target, _ := def.target(tt.section)
		prog := &BpfProgram{name: "p", sectionName: tt.section, attachBTF: true, attachTarget: target,
			progType: def.progType, expectedAttachType: def.attachType, attachBTFObjFD: 5, obj: obj}
		err := resolveAttachBTFID(prog)
		if tt.err == nil && err != nil || tt.err != nil && !errors.Is(err, tt.err) {
			t.Errorf("%s: error %v, want %v", tt.section, err, tt.err)
			continue
		}
		if prog.attachBTFObjFD != tt.fd || prog.attachBTFID != tt.id {
			t.Errorf("%s: fd %d, id %d; want fd %d, id %d", tt.section, prog.attachBTFObjFD, prog.attachBTFID, tt.fd, tt.id)
		}
	}
}

// TestBpfProgramSetAttachTargetModule checks that the setter looks a kernel
// function up in the modules too, as bpf_program__set_attach_target does,
// keeps the module's descriptor for the load, and leaves the program
// unchanged when no kernel BTF has the function.
func TestBpfProgramSetAttachTargetModule(t *testing.T) {
	obj := &BpfObject{}
	fakeRegistry(t, obj, []string{"vm_func"}, testModA, testModAB)
	prog := &BpfProgram{name: "p", sectionName: "fentry", attachBTF: true,
		progType: BPF_PROG_TYPE_TRACING, expectedAttachType: BPF_TRACE_FENTRY, obj: obj}

	if err := BpfProgramSetAttachTarget(prog, 0, "mod_ab:dup"); err != nil {
		t.Fatalf("set attach target mod_ab:dup: %v", err)
	}
	want := funcID(t, obj.btfModules[1].spec, "dup")
	if prog.attachBTFObjFD != fdModAB || prog.attachBTFID != want {
		t.Fatalf("fd %d, id %d; want %d and %d", prog.attachBTFObjFD, prog.attachBTFID, fdModAB, want)
	}

	err := BpfProgramSetAttachTarget(prog, 0, "gobpfgo_missing")
	checkSetAttachTargetError(t, err, "bpf_program__set_attach_target", unix.ESRCH)
	if prog.attachBTFObjFD != fdModAB || prog.attachBTFID != want {
		t.Fatalf("fd %d, id %d after a failed lookup; want %d and %d", prog.attachBTFObjFD, prog.attachBTFID, fdModAB, want)
	}

	if err := BpfProgramSetAttachTarget(prog, 0, "vm_func"); err != nil {
		t.Fatalf("set attach target vm_func: %v", err)
	}
	if prog.attachBTFObjFD != 0 || prog.attachBTFID != funcID(t, obj.btfVmlinux, "vm_func") {
		t.Fatalf("fd %d, id %d; want vmlinux", prog.attachBTFObjFD, prog.attachBTFID)
	}
}

// TestTracingMultiModFD checks the BTF object a tracing multi program is
// loaded against: vmlinux, descriptor 0, for a bare section or a pattern
// without a module, and the registry descriptor of the module a
// "module:pattern" target names exactly. A module that is not loaded is
// EINVAL and leaves the descriptor as it was; other programs pass
// unchanged, among them a struct_ops program for member 59, 60 or 61,
// whose expected attach type, the member's index, equals a tracing multi
// attach type.
func TestTracingMultiModFD(t *testing.T) {
	obj := &BpfObject{}
	fakeRegistry(t, obj, nil, testModA, testModAB)

	for _, member := range []BpfAttachType{BPF_TRACE_FENTRY_MULTI, BPF_TRACE_FEXIT_MULTI, BPF_TRACE_FSESSION_MULTI} {
		prog := &BpfProgram{name: "p", sectionName: "struct_ops/member", progType: BPF_PROG_TYPE_STRUCT_OPS, expectedAttachType: member, attachBTFObjFD: 9, obj: obj}
		if err := tracingMultiModFD(prog); err != nil || prog.attachBTFObjFD != 9 {
			t.Errorf("struct_ops member %d: error %v, attach BTF object fd %d, want nil and 9", member, err, prog.attachBTFObjFD)
		}
	}

	tests := []struct {
		section string
		fd      int
		err     error
	}{
		{"fentry.multi/do_sys_open*", 0, nil},
		{"fentry.multi", 0, nil},
		{"fexit.multi.s/vfs_*", 0, nil},
		{"fexit.multi.s/mod_a:a_*", fdModA, nil},
		{"fsession.multi/mod_ab:dup", fdModAB, nil},
		{"fentry.multi/mod_a:f+x:y", fdModA, nil},
		{"fentry.multi.s/mod:a_func", 9, unix.EINVAL},
		{"fentry.multi/:a_func", 9, unix.EINVAL},
		{"fsession.multi.s/gone:f", 9, unix.EINVAL},
		{"kprobe/mod_a:f", 9, nil},
		{"fentry/mod_a:a_func", 9, nil},
	}
	for _, tt := range tests {
		def, _ := findSecDef(tt.section)
		prog := &BpfProgram{name: "p", sectionName: tt.section, progType: def.progType, expectedAttachType: def.attachType, attachBTFObjFD: 9, obj: obj}
		err := tracingMultiModFD(prog)
		if tt.err == nil && err != nil || tt.err != nil && !errors.Is(err, tt.err) {
			t.Errorf("%q: error %v, want %v", tt.section, err, tt.err)
		}
		if prog.attachBTFObjFD != tt.fd {
			t.Errorf("%q: attach BTF object fd %d, want %d", tt.section, prog.attachBTFObjFD, tt.fd)
		}
	}
}

// TestBtfModAllowed checks the allowlist predicate, libbpf's
// is_btf_mod_allowed: a nil list allows every module, an empty one none,
// and any other exactly the names it holds, compared in full.
func TestBtfModAllowed(t *testing.T) {
	tests := []struct {
		allow []string
		name  string
		want  bool
	}{
		{nil, "mod_a", true},
		{nil, "", true},
		{[]string{}, "mod_a", false},
		{[]string{"mod_a"}, "mod_a", true},
		{[]string{"mod_a"}, "mod_ab", false},
		{[]string{"mod_a"}, "mod", false},
		{[]string{"mod_a", "mod_ab", "other"}, "mod_ab", true},
		{[]string{"mod_a", "mod_ab", "other"}, "other", true},
		{[]string{"mod_a", "mod_ab", "other"}, "mod_b", false},
	}
	for _, tt := range tests {
		if got := btfModAllowed(tt.allow, tt.name); got != tt.want {
			t.Errorf("btfModAllowed(%#v, %q) = %v, want %v", tt.allow, tt.name, got, tt.want)
		}
	}
}

// TestBtfModuleAllowlistOpen checks that the open copies
// BpfObjectOpenOpts.BtfModuleAllowlist into the object, nil as nil, empty
// as empty but not nil and a list name for name, and that changing the
// caller's slice afterwards leaves the copy as it was.
func TestBtfModuleAllowlistOpen(t *testing.T) {
	if obj := openProg(t, "kprobe.bpf.o"); obj.btfModuleAllowlist != nil {
		t.Errorf("allowlist without options = %#v, want nil", obj.btfModuleAllowlist)
	}
	if obj := openProgOpts(t, "kprobe.bpf.o", &BpfObjectOpenOpts{}); obj.btfModuleAllowlist != nil {
		t.Errorf("allowlist of nil = %#v, want nil", obj.btfModuleAllowlist)
	}
	obj := openProgOpts(t, "kprobe.bpf.o", &BpfObjectOpenOpts{BtfModuleAllowlist: []string{}})
	if obj.btfModuleAllowlist == nil || len(obj.btfModuleAllowlist) != 0 {
		t.Errorf("allowlist of an empty slice = %#v, want empty but not nil", obj.btfModuleAllowlist)
	}

	allow := make([]string, 2, 4)
	copy(allow, []string{"mod_a", "other"})
	obj = openProgOpts(t, "kprobe.bpf.o", &BpfObjectOpenOpts{BtfModuleAllowlist: allow})
	allow[0] = "changed"
	_ = append(allow, "appended")
	if got := obj.btfModuleAllowlist; len(got) != 2 || got[0] != "mod_a" || got[1] != "other" {
		t.Errorf("allowlist after the caller changed it = %#v, want [mod_a other]", got)
	}
}

// TestBtfModuleAllowlistNames checks that the open refuses an allowlist
// with an empty or a repeated name with EINVAL, as libbpf's
// bpf_object__open does.
func TestBtfModuleAllowlistNames(t *testing.T) {
	for _, allow := range [][]string{
		{""},
		{"mod_a", ""},
		{"mod_a", "mod_a"},
		{"mod_a", "other", "mod_a"},
	} {
		_, err := BpfObjectOpenFile(progsDir+"/kprobe.bpf.o", &BpfObjectOpenOpts{BtfModuleAllowlist: allow})
		var lerr *Error
		if !errors.As(err, &lerr) || lerr.Op != "bpf_object__open" || lerr.Errno != unix.EINVAL {
			t.Errorf("open with allowlist %q: error = %v, want bpf_object__open EINVAL", allow, err)
		}
	}
}

// TestCoreModuleAllowlist checks that the CO-RE relocation targets follow
// the object's module allowlist: the vmlinux BTF and every module of
// /sys/kernel/btf for a nil list, vmlinux alone for an empty list or one
// that names no loaded module, and vmlinux and the one module a list names.
// It needs only a readable /sys/kernel/btf and skips without one.
func TestCoreModuleAllowlist(t *testing.T) {
	if _, err := os.Stat(vmlinuxBTFPath); err != nil {
		t.Skipf("kernel BTF unavailable: %v", err)
	}
	var module string
	if entries, err := os.ReadDir(kernelBTFDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && e.Name() != "vmlinux" {
				module = e.Name()
				break
			}
		}
	}

	all := loadAllowedKernelBTFs(requireKernelBTF(t), nil)
	if module != "" && len(all) < 2 {
		t.Errorf("nil allowlist loaded %d BTFs, want vmlinux and the modules", len(all))
	}

	type allowCase struct {
		allow []string
		want  int
	}
	cases := []allowCase{{[]string{}, 1}, {[]string{"gobpfgo_no_such_module"}, 1}}
	if module != "" {
		cases = append(cases, allowCase{[]string{module}, 2})
	}
	for _, tt := range cases {
		obj := openProgOpts(t, "core.bpf.o", &BpfObjectOpenOpts{BtfModuleAllowlist: tt.allow})
		_, kernels, err := objectCoreRelocations(obj)
		if err != nil {
			t.Fatalf("objectCoreRelocations with %#v: %v", tt.allow, err)
		}
		if len(kernels) != tt.want {
			t.Errorf("allowlist %#v gave %d CO-RE targets, want %d", tt.allow, len(kernels), tt.want)
		}
	}
}
