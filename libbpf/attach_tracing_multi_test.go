// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// testBTF builds a BTF type by type for the tracing multi tests.
type testBTF struct {
	types []btf.Type
	strs  []byte
}

func newTestBTF() *testBTF {
	return &testBTF{types: []btf.Type{{Kind: btf.KindVoid}}, strs: []byte{0}}
}

// add appends t, named name unless name is empty, and returns its id.
func (b *testBTF) add(name string, t btf.Type) uint32 {
	if name != "" {
		t.NameOff = uint32(len(b.strs))
		b.strs = append(append(b.strs, name...), 0)
	}
	b.types = append(b.types, t)
	return uint32(len(b.types) - 1)
}

// sized appends a type of kind and byte size.
func (b *testBTF) sized(name string, kind btf.Kind, size uint32) uint32 {
	t := btf.Type{Kind: kind, SizeOrType: size}
	if kind == btf.KindInt {
		t.Int = &btf.Int{Encoding: size * 8}
	}
	return b.add(name, t)
}

// ref appends a pointer, typedef or modifier of kind to target.
func (b *testBTF) ref(name string, kind btf.Kind, target uint32) uint32 {
	return b.add(name, btf.Type{Kind: kind, SizeOrType: target})
}

// fn appends a function prototype returning ret with args and a global FUNC
// name of it, and returns the FUNC's id.
func (b *testBTF) fn(name string, ret uint32, args ...uint32) uint32 {
	params := make([]btf.Param, len(args))
	for i, arg := range args {
		params[i] = btf.Param{Type: arg}
	}
	proto := b.add("", btf.Type{Kind: btf.KindFuncProto, SizeOrType: ret, Params: params})
	return b.add(name, btf.Type{Kind: btf.KindFunc, Vlen: btfFuncGlobal, SizeOrType: proto})
}

func (b *testBTF) spec(t *testing.T) *btf.Spec {
	t.Helper()
	return newTestSpec(t, b.types, string(b.strs))
}

// traceFuncCase is a FUNC of traceFuncBTF and whether a tracing program can
// attach to it.
type traceFuncCase struct {
	name      string
	id        uint32
	traceable bool
}

// traceFuncBTF returns a BTF with a function for each rule of
// btfTypeIsTraceableFunc, named after the rule, and the cases.
func traceFuncBTF(t *testing.T) (*btf.Spec, []traceFuncCase) {
	t.Helper()

	b := newTestBTF()
	i32 := b.sized("int", btf.KindInt, 4)
	i8 := b.sized("char", btf.KindInt, 1)
	ptr := b.ref("", btf.KindPtr, i32)
	s16 := b.sized("s16", btf.KindStruct, 16)
	s24 := b.sized("s24", btf.KindStruct, 24)
	u8 := b.sized("u8", btf.KindUnion, 8)
	f64 := b.sized("double", btf.KindFloat, 8)
	e32 := b.sized("e32", btf.KindEnum, 4)
	e64 := b.sized("e64", btf.KindEnum64, 8)
	typedef := b.ref("t_int", btf.KindTypedef, i32)
	constTypedef := b.ref("", btf.KindConst, typedef)
	constVoid := b.ref("", btf.KindConst, 0)
	volatileTag := b.ref("tag", btf.KindTypeTag, b.ref("", btf.KindVolatile, ptr))
	chain := func(depth int) uint32 {
		id := i32
		for range depth {
			id = b.ref("", btf.KindTypedef, id)
		}
		return id
	}
	args := func(n int) []uint32 { return slices.Repeat([]uint32{i32}, n) }

	var cases []traceFuncCase
	add := func(name string, traceable bool, ret uint32, params ...uint32) {
		cases = append(cases, traceFuncCase{name, b.fn(name, ret, params...), traceable})
	}
	add("f_void", true, 0)
	add("f_scalars", true, i32, i8, ptr, e32, e64)
	add("f_ptr_ret", true, ptr, i32)
	add("f_struct16_arg", true, 0, s16)
	add("f_union_arg", true, 0, u8)
	add("f_modifiers", true, 0, typedef, constTypedef, volatileTag)
	add("f_12_args", true, 0, args(12)...)
	add("f_31_typedefs", true, 0, chain(31))
	add("f_13_args", false, 0, args(13)...)
	add("f_struct_ret", false, s16)
	add("f_union_ret", false, u8)
	add("f_float_ret", false, f64)
	add("f_struct24_arg", false, 0, s24)
	add("f_float_arg", false, 0, f64)
	add("f_const_void_arg", false, 0, constVoid)
	add("f_varargs", false, 0, i32, 0)
	add("f_void_arg", false, 0, 0, i32)
	add("f_32_typedefs", false, 0, chain(32))
	add("f_missing_arg", false, 0, 9999)
	return b.spec(t), cases
}

// TestBtfTypeIsTraceableFunc checks each rule of the traceable function
// check: argument count, variadic and void arguments, argument sizes up to
// 16 bytes after modifiers and typedefs, the 32-modifier limit, and struct,
// union and unsized returns. A type that is not a FUNC is not traceable.
func TestBtfTypeIsTraceableFunc(t *testing.T) {
	spec, cases := traceFuncBTF(t)
	for _, c := range cases {
		typ, err := spec.TypeByID(c.id)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := btfTypeIsTraceableFunc(spec, typ); got != c.traceable {
			t.Errorf("%s: traceable %v, want %v", c.name, got, c.traceable)
		}
	}
	notFunc, _ := spec.TypeByID(1)
	if btfTypeIsTraceableFunc(spec, notFunc) {
		t.Error("int: traceable, want a FUNC only")
	}
}

// TestCollectBtfFuncIDsByGlob checks that the collection keeps the traceable
// FUNCs whose names match the glob, in type id order, and that a module's
// split BTF is searched from id 1, its vmlinux base types first.
func TestCollectBtfFuncIDsByGlob(t *testing.T) {
	spec, cases := traceFuncBTF(t)
	var want []uint32
	for _, c := range cases {
		if c.traceable {
			want = append(want, c.id)
		}
	}
	if got := collectBtfFuncIDsByGlob(spec, "f_*"); !slices.Equal(got, want) {
		t.Errorf("f_*: ids %v, want the traceable %v", got, want)
	}
	if got := collectBtfFuncIDsByGlob(spec, "f_?_args"); got != nil {
		t.Errorf("f_?_args: ids %v, want none", got)
	}
	if got := collectBtfFuncIDsByGlob(spec, "f_1?_args"); !slices.Equal(got, []uint32{cases[6].id}) {
		t.Errorf("f_1?_args: ids %v, want f_12_args %d", got, cases[6].id)
	}

	base := kernelBTF(t, funcDecl("sys_getpid"), funcDecl("other"), funcDecl("sys_getppid"))
	mod := splitModuleBTF(t, base, funcDecl("sys_getpgid"), funcDecl("mod_func"))
	vmPid, vmPpid, modPgid := funcID(t, base, "sys_getpid"), funcID(t, base, "sys_getppid"), funcID(t, mod, "sys_getpgid")
	if got := collectBtfFuncIDsByGlob(mod, "sys_getp*id"); !slices.Equal(got, []uint32{vmPid, vmPpid, modPgid}) {
		t.Errorf("module sys_getp*id: ids %v, want base %d, %d then module %d", got, vmPid, vmPpid, modPgid)
	}
	if got := collectBtfFuncIDsByGlob(base, "sys_getp*id"); !slices.Equal(got, []uint32{vmPid, vmPpid}) {
		t.Errorf("vmlinux sys_getp*id: ids %v, want %d, %d", got, vmPid, vmPpid)
	}
}

// tracingMultiProgram returns a program with a descriptor no process has
// open, of an object with a fake registry: vmlinux defines vm_getpid and
// vm_getppid, module mod_a a_func, dup and bpf_lsm_mod_hook, and module
// mod_ab ab_func and dup.
func tracingMultiProgram(t *testing.T) *BpfProgram {
	t.Helper()

	obj := &BpfObject{}
	fakeRegistry(t, obj, []string{"vm_getpid", "vm_getppid"}, testModA, testModAB)
	prog := fakeLoadedProgram()
	prog.name = "multi"
	prog.obj = obj
	prog.expectedAttachType = BPF_TRACE_FENTRY_MULTI
	return prog
}

// TestCollectFuncIDsKeepsManualBTFs checks that a pattern lookup releases
// the kernel BTFs it loaded, but keeps them, and the fd array, for an
// object with a MANUAL program, which BpfProgramLoad may still load
// against them.
func TestCollectFuncIDsKeepsManualBTFs(t *testing.T) {
	prog := tracingMultiProgram(t)
	obj := prog.obj
	obj.hasManualProgs = true
	obj.fdArray = []int32{0}
	if _, err := collectFuncIDsByGlob(prog, "vm_get*"); err != nil {
		t.Fatalf("collect with a MANUAL program: %v", err)
	}
	if obj.btfVmlinux == nil || !obj.btfModulesLoaded || obj.fdArray == nil {
		t.Errorf("kernel BTFs released for an object with a MANUAL program")
	}

	obj.hasManualProgs = false
	if _, err := collectFuncIDsByGlob(prog, "vm_get*"); err != nil {
		t.Fatalf("collect without a MANUAL program: %v", err)
	}
	if obj.btfVmlinux != nil || obj.btfModulesLoaded || obj.fdArray != nil {
		t.Errorf("kernel BTFs kept for an object without a MANUAL program")
	}
}

// TestTracingMultiLinkInputs checks the inputs of
// BpfProgramAttachTracingMulti in libbpf's order and the ids and cookies
// it sends: ids or a pattern, never both or neither, cookies only with ids
// and one per id, a module pattern resolved in that module's BTF, base
// types first, a plain pattern refused for a program loaded against a
// module, and a pattern without a traceable match refused. A pattern
// releases the registry it loaded.
func TestTracingMultiLinkInputs(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		opts    *BpfTracingMultiOpts
		modFD   int
		ids     []string
		cookies []uint64
		err     error
	}{
		{name: "vmlinux pattern", pattern: "vm_getp*id", ids: []string{"vm_getpid", "vm_getppid"}},
		{name: "vmlinux pattern, nil options fields", pattern: "vm_getpid", opts: &BpfTracingMultiOpts{}, ids: []string{"vm_getpid"}},
		{name: "module pattern", pattern: "mod_a:*", modFD: fdModA, ids: []string{"vm_getpid", "vm_getppid", "a_func", "dup", "bpf_lsm_mod_hook"}},
		{name: "module pattern with base types", pattern: "mod_ab:vm_getpid", ids: []string{"vm_getpid"}},
		{name: "module pattern on a vmlinux program", pattern: "mod_ab:dup", ids: []string{"mod_ab:dup"}},
		{name: "ids", opts: &BpfTracingMultiOpts{IDs: []uint32{7, 5}}, ids: []string{"#7", "#5"}},
		{name: "ids and cookies", opts: &BpfTracingMultiOpts{IDs: []uint32{7, 5}, Cookies: []uint64{1, 2}}, ids: []string{"#7", "#5"}, cookies: []uint64{1, 2}},
		{name: "empty ids", opts: &BpfTracingMultiOpts{IDs: []uint32{}}, err: unix.EINVAL},
		{name: "empty ids with a pattern", pattern: "vm_*", opts: &BpfTracingMultiOpts{IDs: []uint32{}}, err: unix.EINVAL},
		{name: "pattern and ids", pattern: "vm_*", opts: &BpfTracingMultiOpts{IDs: []uint32{7}}, err: unix.EINVAL},
		{name: "pattern and cookies", pattern: "vm_*", opts: &BpfTracingMultiOpts{Cookies: []uint64{1}}, err: unix.EINVAL},
		{name: "pattern and empty cookies", pattern: "vm_*", opts: &BpfTracingMultiOpts{Cookies: []uint64{}}, err: unix.EINVAL},
		{name: "neither", err: unix.EINVAL},
		{name: "cookies alone", opts: &BpfTracingMultiOpts{Cookies: []uint64{1}}, err: unix.EINVAL},
		{name: "short cookies", opts: &BpfTracingMultiOpts{IDs: []uint32{7, 5}, Cookies: []uint64{1}}, err: unix.EINVAL},
		{name: "empty cookies", opts: &BpfTracingMultiOpts{IDs: []uint32{7}, Cookies: []uint64{}}, err: unix.EINVAL},
		{name: "no match", pattern: "nothing*", err: unix.EINVAL},
		{name: "module not loaded", pattern: "mod:a_func", err: unix.EINVAL},
		{name: "empty module", pattern: ":vm_getpid", err: unix.EINVAL},
		{name: "plain pattern on a module program", pattern: "vm_getpid", modFD: fdModA, err: unix.EINVAL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prog := tracingMultiProgram(t)
			prog.attachBTFObjFD = tt.modFD
			want := tracingMultiWantIDs(t, prog.obj, tt.ids)

			tm, err := tracingMultiLink(prog, tt.pattern, tt.opts)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("error %v, want %v", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("tracingMultiLink: %v", err)
			}
			if !slices.Equal(tm.IDs, want) || !slices.Equal(tm.Cookies, tt.cookies) {
				t.Fatalf("ids %v, cookies %v; want %v, %v", tm.IDs, tm.Cookies, want, tt.cookies)
			}
			if tt.pattern != "" && (prog.obj.btfModulesLoaded || prog.obj.btfVmlinux != nil) {
				t.Fatal("the pattern left the registry loaded")
			}
		})
	}
}

// tracingMultiWantIDs returns the ids names give: "#<id>" as is, a vmlinux
// function by name, "module:function" in that module's BTF and any other
// name in the first module's.
func tracingMultiWantIDs(t *testing.T, obj *BpfObject, names []string) []uint32 {
	t.Helper()

	var ids []uint32
	for _, name := range names {
		var id uint32
		switch {
		case name[0] == '#':
			id = uint32(name[1] - '0')
		case findByNameKind(obj.btfVmlinux, 1, name, btf.KindFunc) != 0:
			id = funcID(t, obj.btfVmlinux, name)
		default:
			mod := findAttachModule(obj, name)
			if mod == nil {
				mod = &obj.btfModules[0]
			} else {
				name = name[len(mod.name)+1:]
			}
			id = funcID(t, mod.spec, name)
		}
		ids = append(ids, id)
	}
	return ids
}

// TestBpfProgramAttachTracingMultiRefused checks that the attach rejects a
// nil or unloaded program and invalid inputs with EINVAL and the attach's
// op, and that valid ids reach the kernel, which refuses the descriptor no
// process has open; see checkReachedLinkCreate.
func TestBpfProgramAttachTracingMultiRefused(t *testing.T) {
	const op = "bpf_program__attach_tracing_multi"

	link, err := BpfProgramAttachTracingMulti(nil, "vm_*", nil)
	checkAttachError(t, link, err, op, unix.EINVAL)
	link, err = BpfProgramAttachTracingMulti(&BpfProgram{fd: -1}, "vm_*", nil)
	checkAttachError(t, link, err, op, unix.EINVAL)
	link, err = BpfProgramAttachTracingMulti(tracingMultiProgram(t), "nothing*", nil)
	checkAttachError(t, link, err, op, unix.EINVAL)

	link, err = BpfProgramAttachTracingMulti(tracingMultiProgram(t), "", &BpfTracingMultiOpts{IDs: []uint32{1}, Cookies: []uint64{2}})
	checkReachedLinkCreate(t, link, err)
}

// checkReachedLinkCreate requires a tracing multi attach of the program
// tracingMultiProgram returns to have failed in BPF_LINK_CREATE, not in the
// input checks: the kernel refuses the descriptor no process has open with
// EBADF, the call with EPERM without privileges, and a kernel older than
// the tracing multi member, such as 5.10, the attribute with EINVAL.
func checkReachedLinkCreate(t *testing.T, link *BpfLink, err error) {
	t.Helper()

	if link != nil {
		BpfLinkDestroy(link)
		t.Fatal("attach with a closed program descriptor returned a link")
	}
	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_program__attach_tracing_multi" || !strings.HasPrefix(e.Log, "prog 'multi': failed to attach: ") {
		t.Fatalf("attach error = %#v, want the kernel's refusal of BPF_LINK_CREATE", err)
	}
}

// TestAttachTracingMultiSection checks the automatic attach of tracing multi
// sections: the target is cut at the first byte outside [a-zA-Z0-9_.*?:]
// and passed as the pattern, an empty pattern is EINVAL from the automatic
// attach, the attach's own refusals keep its op, and a pattern that matches
// reaches BPF_LINK_CREATE.
func TestAttachTracingMultiSection(t *testing.T) {
	tests := []struct {
		section string
		op      string
		errno   unix.Errno
	}{
		{"fentry.multi/", "bpf_program__attach", unix.EINVAL},
		{"fexit.multi/+vm_getpid", "bpf_program__attach", unix.EINVAL},
		{"fsession.multi.s/-x", "bpf_program__attach", unix.EINVAL},
		{"fentry.multi/nothing*", "bpf_program__attach_tracing_multi", unix.EINVAL},
		{"fexit.multi.s/mod:a_func", "bpf_program__attach_tracing_multi", unix.EINVAL},
		{"fentry.multi", "bpf_program__attach", unix.EOPNOTSUPP},
		{"fsession.multi.s", "bpf_program__attach", unix.EOPNOTSUPP},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			prog := tracingMultiProgram(t)
			setSection(prog, tt.section)
			link, err := BpfProgramAttach(prog)
			checkAttachError(t, link, err, tt.op, tt.errno)
		})
	}

	prog := tracingMultiProgram(t)
	setSection(prog, "fentry.multi.s/vm_getp*id+0x10")
	link, err := BpfProgramAttach(prog)
	checkReachedLinkCreate(t, link, err)
}

// TestCutSectionPattern checks the scanf %[a-zA-Z0-9_.*?] cut of kprobe
// multi section targets and the tracing multi form, which accepts ':'.
func TestCutSectionPattern(t *testing.T) {
	tests := []struct {
		target, extra, want string
	}{
		{"do_sys_open*", "", "do_sys_open*"},
		{"mod:func_*", "", "mod"},
		{"mod:func_*", ":", "mod:func_*"},
		{"a.b?c+0x10", ":", "a.b?c"},
		{"vfs_read/x", ":", "vfs_read"},
		{"+x", ":", ""},
		{"", ":", ""},
		{"f\n", ":", "f"},
	}
	for _, tt := range tests {
		if got := cutSectionPattern(tt.target, tt.extra); got != tt.want {
			t.Errorf("cutSectionPattern(%q, %q) = %q, want %q", tt.target, tt.extra, got, tt.want)
		}
	}
}
