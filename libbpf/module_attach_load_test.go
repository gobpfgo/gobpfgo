// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/btf"
)

// moduleTargetPlaceholder is MODULE_TARGET of testdata/progs/module_target.h,
// the section target the module fixtures carry until retargetObject
// replaces it.
const moduleTargetPlaceholder = "gobpfgo_module_target_" +
	"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

// maxModuleTraceArgs is the most arguments a module function the tests
// attach to may take, MAX_BPF_FUNC_ARGS.
const maxModuleTraceArgs = 12

// moduleAttachTarget is a function of a loaded kernel module that a tracing
// program can attach to: the module, the id of its BTF object, the function
// and its type id in that BTF.
type moduleAttachTarget struct {
	module   string
	btfObjID uint32
	fn       string
	btfID    uint32
}

// String returns the "module:function" attach target.
func (m moduleAttachTarget) String() string {
	return m.module + ":" + m.fn
}

// TestBpfProgramAttachModuleFentry loads fentry_module.bpf.o retargeted to
// a function of a loaded module, which the load must resolve in that
// module's BTF, attaches it through its section and checks the tracing
// link: the program loaded against the function's id, and the link's
// fdinfo names the module's BTF object and the function, on kernels that
// print the target ids. It skips when no loaded module has a function the
// test can attach to; see findModuleAttachTarget.
func TestBpfProgramAttachModuleFentry(t *testing.T) {
	target := findModuleAttachTarget(t)
	t.Logf("target %s: BTF object %d, type %d", target, target.btfObjID, target.btfID)
	obj := openRetargeted(t, "fentry_module.bpf.o", target.String())
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	if err != nil {
		t.Fatalf("load fentry/%s: %v", target, err)
	}
	prog := findProgram(t, obj, "handle_module_fentry")
	if prog.attachBTFID != target.btfID {
		t.Fatalf("attach BTF id = %d, want %d of %s", prog.attachBTFID, target.btfID, target)
	}

	link, err := BpfProgramAttach(prog)
	if err != nil {
		t.Fatalf("attach fentry/%s: %v", target, err)
	}
	checkLinkFdinfo(t, link, prog, "tracing", map[string]string{"attach_type": strconv.Itoa(int(BPF_TRACE_FENTRY))})
	info := fdinfo(t, BpfLinkFD(link))
	destroyLink(t, link)

	want := map[string]uint32{"target_obj_id": target.btfObjID, "target_btf_id": target.btfID}
	for _, key := range []string{"target_obj_id", "target_btf_id"} {
		if got := linkFdinfoField(t, info, key, tracingTargetIDSince); got != strconv.FormatUint(uint64(want[key]), 10) {
			t.Errorf("%s = %q, want %d", key, got, want[key])
		}
	}
}

// findModuleAttachTarget returns the first function, in module registry
// and BTF id order, of a loaded module that a tracing program can attach to
// by "module:function": a FUNC of the module's own BTF whose FUNC_PROTO
// takes at most 12 arguments, each an integer, enum or pointer, that the
// module's text symbols in /proc/kallsyms list and, when tracefs is
// readable, available_filter_functions lists for the module. The name must
// not be a vmlinux FUNC or appear twice in the module, no other module's
// name may start with the module's, since the lookup tries those too, and
// the target must fit moduleTargetPlaceholder. It skips when the kernel BTF
// or the module registry cannot be read, when the kernel hides the symbol
// addresses, and when no module qualifies.
func findModuleAttachTarget(t *testing.T) moduleAttachTarget {
	t.Helper()

	obj := &BpfObject{}
	defer obj.closeModuleBTFs()
	if err := forceVmlinuxBTF(obj); err != nil {
		t.Skipf("kernel BTF: %v", err)
	}
	if err := loadModuleBTFs(obj); err != nil {
		skipIfNotPermitted(t, err)
		t.Fatalf("module BTF registry: %v", err)
	}
	if len(obj.btfModules) == 0 {
		t.Skip("no module BTF: the kernel has none or the caller may not list BTF objects")
	}
	symbols := moduleTextSymbols(t)
	traceable := moduleFtraceFunctions()

	for i := range obj.btfModules {
		mod := &obj.btfModules[i]
		if moduleNameIsPrefix(obj.btfModules, mod.name) {
			continue
		}
		for id := mod.spec.StartID(); ; id++ {
			typ, err := mod.spec.TypeByID(id)
			if err != nil {
				break
			}
			key := mod.name + ":" + typ.Name
			if typ.Kind != btf.KindFunc || len(key) > len(moduleTargetPlaceholder) ||
				!symbols[key] || traceable != nil && !traceable[key] ||
				!scalarArgsFunc(mod.spec, typ) ||
				findByNameKind(obj.btfVmlinux, 1, typ.Name, btf.KindFunc) != 0 ||
				findByNameKind(mod.spec, mod.spec.StartID(), typ.Name, btf.KindFunc) != id {
				continue
			}
			return moduleAttachTarget{module: mod.name, btfObjID: mod.id, fn: typ.Name, btfID: id}
		}
	}
	t.Skipf("no loaded module has a function the test can attach to among %d module BTFs", len(obj.btfModules))
	return moduleAttachTarget{}
}

// moduleNameIsPrefix reports whether name is a proper prefix of the name of
// another module in mods.
func moduleNameIsPrefix(mods []moduleBTF, name string) bool {
	for _, mod := range mods {
		if mod.name != name && strings.HasPrefix(mod.name, name) {
			return true
		}
	}
	return false
}

// scalarArgsFunc reports whether the FUNC fn of spec has a FUNC_PROTO of at
// most maxModuleTraceArgs arguments, none variadic, each of which is an
// integer, enum or pointer once modifiers and typedefs are skipped.
func scalarArgsFunc(spec *btf.Spec, fn *btf.Type) bool {
	proto, err := spec.TypeByID(fn.SizeOrType)
	if err != nil || proto.Kind != btf.KindFuncProto || len(proto.Params) > maxModuleTraceArgs {
		return false
	}
	for _, param := range proto.Params {
		if param.Type == 0 {
			return false
		}
		arg, _ := skipModsAndTypedefs(spec, param.Type)
		if arg == nil {
			return false
		}
		switch arg.Kind {
		case btf.KindInt, btf.KindEnum, btf.KindEnum64, btf.KindPtr:
		default:
			return false
		}
	}
	return true
}

// moduleTextSymbols returns the text symbols /proc/kallsyms lists for
// modules, as "module:name" keys. It skips the test when the kernel shows
// the caller no symbol addresses.
func moduleTextSymbols(t *testing.T) map[string]bool {
	t.Helper()

	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		t.Skipf("kallsyms: %v", err)
	}
	defer f.Close()

	symbols := make(map[string]bool)
	visible := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 4 || fields[1] != "t" && fields[1] != "T" {
			continue
		}
		if strings.Trim(fields[0], "0") != "" {
			visible = true
		}
		module := strings.TrimSuffix(strings.TrimPrefix(fields[3], "["), "]")
		symbols[module+":"+fields[2]] = true
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read kallsyms: %v", err)
	}
	if !visible {
		t.Skip("kallsyms hides the symbol addresses from this caller")
	}
	return symbols
}

// moduleFtraceFunctions returns the module functions tracefs
// available_filter_functions lists, as "module:name" keys, or nil when the
// file cannot be read.
func moduleFtraceFunctions() map[string]bool {
	data, err := os.ReadFile(filepath.Join(tracefsRoot(), "available_filter_functions"))
	if err != nil {
		return nil
	}
	funcs := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			module := strings.TrimSuffix(strings.TrimPrefix(fields[1], "["), "]")
			funcs[module+":"+fields[0]] = true
		}
	}
	return funcs
}

// openRetargeted opens the fixture object name from memory with its
// module placeholder replaced by target, see retargetObject, until the test
// ends.
func openRetargeted(t *testing.T, name, target string) *BpfObject {
	t.Helper()

	data, err := os.ReadFile(progsDir + "/" + name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	data, err = retargetObject(data, target)
	if err != nil {
		t.Fatalf("retarget %s to %s: %v", name, target, err)
	}
	objName := strings.TrimSuffix(name, ".bpf.o")
	obj, err := BpfObjectOpenMem(data, &BpfObjectOpenOpts{ObjectName: &objName})
	if err != nil {
		t.Fatalf("open %s retargeted to %s: %v", name, target, err)
	}
	t.Cleanup(func() { BpfObjectClose(obj) })
	return obj
}

// retargetObject returns a copy of the object file data in which every
// NUL-terminated moduleTargetPlaceholder, in the section names and the BTF
// strings alike, reads target followed by NUL bytes, so every offset stays.
// It fails when the placeholder is missing, is not NUL-terminated, or is
// shorter than target.
func retargetObject(data []byte, target string) ([]byte, error) {
	placeholder := []byte(moduleTargetPlaceholder)
	if len(target) > len(placeholder) {
		return nil, errors.New("target is longer than the placeholder")
	}
	out := bytes.Clone(data)
	found := 0
	for off := 0; ; {
		i := bytes.Index(out[off:], placeholder)
		if i < 0 {
			break
		}
		start := off + i
		end := start + len(placeholder)
		if end >= len(out) || out[end] != 0 {
			return nil, errors.New("placeholder is not NUL-terminated")
		}
		clear(out[start:end])
		copy(out[start:], target)
		found++
		off = end
	}
	if found == 0 {
		return nil, errors.New("object has no placeholder")
	}
	return out, nil
}
