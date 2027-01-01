// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 1b5fe836003adb2e5dc649ba600f70523c551d42
// libbpf-symbols: find_attach_btf_id, find_btf_by_prefix_kind, btf_get_kernel_prefix_kind, find_kernel_btf_id, libbpf_find_prog_btf_id, btf_load_from_kernel, libbpf_find_attach_btf_id, bpf_program__set_attach_target, tracing_multi_mod_fd, find_attach_module, is_tracing_multi, btf_get_from_fd

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// resolveAttachBTFID finds the BTF function id a tracing, LSM, tp_btf,
// iterator or freplace program is loaded against, from the section target
// after the section prefix, as libbpf_find_attach_btf_id does. A program
// whose id BpfProgramSetAttachTarget already set keeps it.
//
// A bare section, such as SEC("freplace"), names no target, and its program
// returns EINVAL unless BpfProgramSetAttachTarget set the function. A
// BPF_PROG_TYPE_EXT program, and any program BpfProgramSetAttachTarget gave
// an attach program descriptor, resolves the target in that program's BTF;
// an EXT program without one returns EINVAL, as in libbpf. The other
// programs resolve it in the kernel BTF with findKernelBTFID, which gives
// the program the module's BTF object descriptor when the function is in a
// module; the object's vmlinux BTF and module registry are loaded as
// needed, and a program without an object returns EINVAL. An empty target
// after the slash is looked up like any other.
func resolveAttachBTFID(p *BpfProgram) error {
	if !p.attachBTF && !p.attachProg || p.attachBTFID != 0 {
		return nil
	}
	if !strings.Contains(p.sectionName, "/") {
		return fmt.Errorf("%w: prog '%s': no BTF-based attach target is specified, use BpfProgramSetAttachTarget", unix.EINVAL, p.name)
	}

	if p.progType == BPF_PROG_TYPE_EXT || p.attachProgFD != 0 {
		if p.attachProgFD == 0 {
			return fmt.Errorf("%w: prog '%s': attach program FD is not set, use BpfProgramSetAttachTarget", unix.EINVAL, p.name)
		}
		id, err := findProgBTFID(p.attachTarget, p.attachProgFD, p.obj.token())
		if err != nil {
			return fmt.Errorf("prog '%s': failed to find BPF program (FD %d) BTF ID for '%s': %w", p.name, p.attachProgFD, p.attachTarget, err)
		}
		p.attachBTFID = id
		p.attachBTFObjFD = 0
		return nil
	}

	if p.obj == nil {
		return fmt.Errorf("%w: prog '%s': no object to resolve '%s' in", unix.EINVAL, p.name, p.attachTarget)
	}
	if err := forceVmlinuxBTF(p.obj); err != nil {
		return err
	}
	fd, id, err := findKernelBTFID(p.obj, p.attachTarget, p.expectedAttachType)
	if err != nil {
		return fmt.Errorf("prog '%s': failed to find kernel BTF type ID of '%s': %w", p.name, p.attachTarget, err)
	}
	p.attachBTFID = id
	p.attachBTFObjFD = fd
	return nil
}

// tracingMultiModFD gives a tracing multi program, an fentry.multi,
// fexit.multi or fsession.multi program, the BTF object it is loaded
// against. The target after the first '/' of its section is a pattern for
// vmlinux, descriptor 0, or "module:pattern" for the module of that name,
// whose registry descriptor the load passes without an attach BTF id; the
// matching functions are chosen at attach. A section without a '/' uses
// vmlinux too. A module that is not loaded, or a registry that cannot be
// read, is EINVAL and leaves the program unchanged; a missing vmlinux BTF
// is forceVmlinuxBTF's ESRCH. Other programs pass unchanged, a struct_ops
// program among them: its expected attach type is the index of its member,
// which equals a tracing multi attach type for members 59 to 61.
func tracingMultiModFD(p *BpfProgram) error {
	if p.progType != BPF_PROG_TYPE_TRACING || !isTracingMulti(p.expectedAttachType) {
		return nil
	}
	_, target, ok := strings.Cut(p.sectionName, "/")
	if !ok || !strings.Contains(target, ":") {
		p.attachBTFObjFD = 0
		return nil
	}

	if p.obj == nil {
		return fmt.Errorf("%w: prog '%s': no object to find the module of '%s' in", unix.EINVAL, p.name, target)
	}
	if err := forceVmlinuxBTF(p.obj); err != nil {
		return err
	}
	mod := findAttachModule(p.obj, target)
	if mod == nil {
		return fmt.Errorf("%w: prog '%s': no loaded module BTF for tracing multi target '%s'", unix.EINVAL, p.name, target)
	}
	p.attachBTFObjFD = mod.fd
	return nil
}

// findAttachModule returns the registry entry of the module a tracing multi
// target "module:pattern" names, the text before the first ':' matched
// exactly, loading obj's module registry first. It returns nil for a
// target without a ':', for a module that is not in the registry and when
// the registry cannot be read.
func findAttachModule(obj *BpfObject, target string) *moduleBTF {
	name, _, ok := strings.Cut(target, ":")
	if !ok {
		return nil
	}
	if err := loadModuleBTFs(obj); err != nil {
		return nil
	}
	for i := range obj.btfModules {
		if obj.btfModules[i].name == name {
			return &obj.btfModules[i]
		}
	}
	return nil
}

// isTracingMulti reports whether attachType is one of the tracing multi
// attach types.
func isTracingMulti(attachType BpfAttachType) bool {
	return attachType == BPF_TRACE_FENTRY_MULTI || attachType == BPF_TRACE_FEXIT_MULTI ||
		attachType == BPF_TRACE_FSESSION_MULTI
}

// btfMaxNameSize bounds a kernel BTF type name an attach target names: the
// prefix, the name and the terminating NUL must fit in it.
const btfMaxNameSize = 128

// findKernelBTFID returns the BTF object descriptor and type id of the
// kernel function, or the tp_btf typedef, an attach target of attachType
// names, with the prefix and kind attachBTFPrefix gives. The target is
// "function", "vmlinux:function" or "module:function", split at the first
// ':'.
//
// The vmlinux BTF, which obj must hold, is searched first, for a target
// without a module or whose module is a prefix of "vmlinux", the empty one
// included; a match returns descriptor 0. Otherwise obj's module registry
// is loaded and each module whose name starts with the target's module, or
// every module for a target without one, is searched in registry order, its
// base vmlinux types first; a match returns that module's descriptor. A
// name not found in one BTF moves on to the next and a miss everywhere is
// ESRCH. A prefix and name of btfMaxNameSize bytes or more is ENAMETOOLONG,
// and a registry that cannot be read returns its error. A target naming
// void is found with id 0 and descriptor 0, which the kernel then refuses.
func findKernelBTFID(obj *BpfObject, target string, attachType BpfAttachType) (int, uint32, error) {
	modName, fnName, qualified := strings.Cut(target, ":")
	if !qualified {
		fnName = target
	}

	if !qualified || strings.HasPrefix("vmlinux", modName) {
		id, err := findAttachBTFID(obj.btfVmlinux, attachType, fnName)
		if !errors.Is(err, unix.ENOENT) {
			return 0, id, err
		}
	}

	if err := loadModuleBTFs(obj); err != nil {
		return 0, 0, err
	}
	for i := range obj.btfModules {
		mod := &obj.btfModules[i]
		if qualified && !strings.HasPrefix(mod.name, modName) {
			continue
		}
		id, err := findAttachBTFID(mod.spec, attachType, fnName)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil || id == 0 {
			return 0, 0, err
		}
		return mod.fd, id, nil
	}
	return 0, 0, unix.ESRCH
}

// findAttachBTFID returns the id of the first type of spec, from id 1 and
// so through the base types of a split BTF first, that an attach target of
// attachType names; see attachBTFPrefix. A missing type is ENOENT, and a
// prefix and name that do not fit btfMaxNameSize are ENAMETOOLONG. void is
// never looked up and returns id 0 without an error.
func findAttachBTFID(spec *btf.Spec, attachType BpfAttachType, target string) (uint32, error) {
	name, kind := attachBTFPrefix(attachType, target)
	if len(name) >= btfMaxNameSize {
		return 0, unix.ENAMETOOLONG
	}
	if name == "void" {
		return 0, nil
	}
	id := findByNameKind(spec, 1, name, kind)
	if id == 0 {
		return 0, unix.ENOENT
	}
	return id, nil
}

// attachBTFPrefix returns the kernel BTF type name and kind for an attach
// target, as btf_get_kernel_prefix_kind does. LSM hooks, for lsm and
// lsm_cgroup programs, are functions named bpf_lsm_<hook>; iterator targets
// are functions named bpf_iter_<target>; tp_btf targets are typedefs named
// btf_trace_<name>; fentry, fexit and the others use the function name.
func attachBTFPrefix(attachType BpfAttachType, target string) (string, btf.Kind) {
	switch attachType {
	case BPF_TRACE_RAW_TP:
		return "btf_trace_" + target, btf.KindTypedef
	case BPF_LSM_MAC, BPF_LSM_CGROUP:
		return "bpf_lsm_" + target, btf.KindFunc
	case BPF_TRACE_ITER:
		return "bpf_iter_" + target, btf.KindFunc
	default:
		return target, btf.KindFunc
	}
}

// findProgBTFID returns the id of the BTF FUNC named name in the BTF of the
// loaded program attachProgFD, as libbpf_find_prog_btf_id does. The program's
// BTF is opened with the BPF token tokenFD, with BPF_F_TOKEN_FD, when it is
// not 0. It returns the kernel errno when the program's info or BTF cannot be
// read, such as EBADFD for a descriptor that is not open, EINVAL when the
// program has no BTF, as libbpf does, and ENOENT when its BTF has no FUNC
// named name.
func findProgBTFID(name string, attachProgFD, tokenFD int) (uint32, error) {
	info, err := sys.ProgInfoByFD(attachProgFD)
	if err != nil {
		return 0, fmt.Errorf("failed bpf_prog_get_info_by_fd for FD %d: %w", attachProgFD, err)
	}
	if info.BtfID == 0 {
		return 0, fmt.Errorf("%w: the target program doesn't have BTF", unix.EINVAL)
	}

	var openFlags uint32
	if tokenFD != 0 {
		openFlags = BPF_F_TOKEN_FD
	}
	fd, err := sys.BtfGetFDByIDOpts(info.BtfID, openFlags, tokenFD)
	if err != nil {
		return 0, fmt.Errorf("failed to get BTF %d of the program: %w", info.BtfID, err)
	}
	defer unix.Close(fd)
	data, err := btfRawFromFD(fd)
	if err != nil {
		return 0, fmt.Errorf("failed to get BTF %d of the program: %w", info.BtfID, err)
	}
	spec, err := btf.Parse(data, binary.NativeEndian)
	if err != nil {
		return 0, fmt.Errorf("failed to get BTF %d of the program: %v: %w", info.BtfID, err, unix.EINVAL)
	}

	id := findByNameKind(spec, 1, name, btf.KindFunc)
	if id == 0 {
		return 0, fmt.Errorf("%w: %s is not found in prog's BTF", unix.ENOENT, name)
	}
	return id, nil
}

// btfGetFromFDSize is the first raw BTF buffer btfRawFromFD offers the
// kernel; a larger BTF is read again with a buffer of its size.
const btfGetFromFDSize = 4096

// btfRawFromFD reads the raw BTF of the descriptor fd from the kernel. The
// first request offers 4 KiB; a larger BTF is requested again with a buffer
// of its size, and a BTF that grew in between returns E2BIG.
func btfRawFromFD(fd int) ([]byte, error) {
	data := make([]byte, btfGetFromFDSize)
	info, err := sys.BtfInfoByFD(fd, data, nil)
	if err == nil && int(info.BtfSize) > len(data) {
		data = make([]byte, info.BtfSize)
		info, err = sys.BtfInfoByFD(fd, data, nil)
	}
	if err != nil {
		return nil, err
	}
	if int(info.BtfSize) > len(data) {
		return nil, unix.E2BIG
	}
	return data[:info.BtfSize], nil
}

// BpfProgramSetAttachTarget sets what a program is loaded against, before
// BpfObjectLoad, as bpf_program__set_attach_target does. attachProgFD is a
// loaded BPF program, such as the program a freplace program replaces a
// function of, or 0 for the kernel; attachFuncName is the function.
//
// With both set, the function's BTF id is looked up in the program's BTF
// now. With only attachProgFD, the section target is looked up in that
// program's BTF at load, and a function id an earlier call set is dropped,
// so the load does not use a function of the previous target; libbpf keeps
// that id. A bare section, such as SEC("freplace"), has no section target,
// so its program needs attachFuncName. With only attachFuncName, the
// function, "function", "vmlinux:function" or "module:function", is looked
// up now in the kernel BTF with the prefix and kind of the program's
// expected attach type, vmlinux first and then the module BTFs, as the load
// looks up a section target; see findKernelBTFID. That loads the object's
// vmlinux BTF and, when the function is not in vmlinux or names a module,
// its module registry, whose descriptors stay open until the load returns
// or the object is closed, and a function in a module makes the load pass
// that module's BTF object. The program keeps attachProgFD, which the
// caller must keep open until the load.
//
// It returns EINVAL for a nil program, a negative attachProgFD, neither
// argument, a program whose object is closed, had BpfObjectLoad called on
// it, successfully or not, or failed its BpfObjectPrepare, and a kernel
// function on a program without an object; a BpfObjectPrepare that
// succeeded does not stop it. It derives the object's token first when the
// object has one to derive, so the lookups below can send it in a user
// namespace, as bpf_program__set_attach_target does; a failed derivation
// returns its error. A failed lookup returns the error findProgBTFID or
// findKernelBTFID reports, such as ESRCH for a function no kernel BTF has,
// and leaves the program unchanged.
func BpfProgramSetAttachTarget(prog *BpfProgram, attachProgFD int, attachFuncName string) error {
	const op = "bpf_program__set_attach_target"

	if prog == nil || attachProgFD < 0 {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if prog.obj != nil && (prog.obj.state >= objLoaded || prog.obj.closed) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': object is loaded or closed", prog.name)}
	}

	if attachProgFD != 0 && attachFuncName == "" {
		prog.attachProgFD = attachProgFD
		prog.attachBTFID = 0
		prog.attachBTFObjFD = 0
		return nil
	}

	if prog.obj != nil {
		if err := prepareToken(prog.obj); err != nil {
			return &Error{Op: op, Errno: errnoFromError(err), Log: err.Error()}
		}
	}

	var fd int
	var id uint32
	var err error
	switch {
	case attachProgFD != 0:
		id, err = findProgBTFID(attachFuncName, attachProgFD, prog.obj.token())
	case attachFuncName == "":
		return &Error{Op: op, Errno: unix.EINVAL}
	default:
		fd, id, err = setAttachKernelTarget(prog, attachFuncName)
	}
	if err != nil {
		return &Error{Op: op, Errno: errnoFromError(err), Log: err.Error()}
	}

	prog.attachBTFID = id
	prog.attachBTFObjFD = fd
	prog.attachProgFD = attachProgFD
	return nil
}

// setAttachKernelTarget loads the vmlinux BTF of prog's object and looks
// name up with findKernelBTFID for BpfProgramSetAttachTarget. A program
// without an object is EINVAL.
func setAttachKernelTarget(prog *BpfProgram, name string) (int, uint32, error) {
	if prog.obj == nil {
		return 0, 0, fmt.Errorf("%w: prog '%s': no object to resolve '%s' in", unix.EINVAL, prog.name, name)
	}
	if err := forceVmlinuxBTF(prog.obj); err != nil {
		return 0, 0, err
	}
	fd, id, err := findKernelBTFID(prog.obj, name, prog.expectedAttachType)
	if err != nil {
		return 0, 0, fmt.Errorf("prog '%s': failed to find kernel BTF type ID of '%s': %w", prog.name, name, err)
	}
	return fd, id, nil
}
