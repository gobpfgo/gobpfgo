// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/features.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: load_module_btfs, is_btf_mod_allowed, bpf_object__load_vmlinux_btf, bpf_object_cleanup_btf, probe_module_btf, obj_needs_vmlinux_btf, prog_needs_vmlinux_btf, map_needs_vmlinux_btf

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// moduleBTF is the BTF of one kernel module, split on top of the vmlinux
// BTF, with the descriptor of its kernel BTF object, which the loader passes
// as the attach BTF object of a program that attaches in the module, and
// its slot in the object's fd array, 0 until a kfunc call needs one.
type moduleBTF struct {
	spec       *btf.Spec
	name       string
	id         uint32
	fd         int
	fdArrayIdx int
}

// btfModuleNameLen is the module name buffer of the BTF info request.
const btfModuleNameLen = 64

// featModuleBTF is kernel module BTF, which the kernel reports with BTF
// object names.
var featModuleBTF = kernelFeature{desc: "module BTF support", probe: infallible(probeModuleBTF)}

// probeModuleBTF reports whether the kernel names BTF objects: it loads a
// BTF with one int type, with the BPF token tokenFD if it is not 0, and
// asks for its name. Module BTF arrived together with the name field of the
// BTF info.
func probeModuleBTF(tokenFD int) bool {
	intType := btf.Type{
		NameOff:    1,
		Kind:       btf.KindInt,
		SizeOrType: 4,
		Int:        &btf.Int{Encoding: btfIntSigned<<24 | 32},
	}
	spec, err := btf.NewSpec(binary.NativeEndian, []btf.Type{{Kind: btf.KindVoid}, intType}, []byte("\x00int\x00"))
	if err != nil {
		return false
	}
	fd, err := sys.BtfLoad(spec.Raw(), nil, 0, tokenFD)
	if err != nil {
		return false
	}
	defer unix.Close(fd)

	_, err = sys.BtfInfoByFD(fd, nil, make([]byte, 16))
	return err == nil
}

// loadVmlinuxBTF reads the running kernel's BTF into obj when the load
// needs it, as objNeedsVmlinuxBTF reports. See forceVmlinuxBTF.
func loadVmlinuxBTF(obj *BpfObject) error {
	if obj.btfVmlinux != nil || !objNeedsVmlinuxBTF(obj) {
		return nil
	}
	return forceVmlinuxBTF(obj)
}

// objNeedsVmlinuxBTF reports whether the load of obj needs the running
// kernel's BTF: for CO-RE relocations, unless BtfCustomPath names their
// target, for a typed .ksyms extern, for a program that is not DISABLED and
// attaches to a kernel type, and for a struct_ops map. A kernel without BTF
// therefore fails the prepare of an object with CO-RE relocations with
// forceVmlinuxBTF's ESRCH, before its externs are resolved, as libbpf's
// does; the relocation then takes that BTF and reads the module BTFs on top
// of it.
func objNeedsVmlinuxBTF(obj *BpfObject) bool {
	if obj.btfCustomPath == nil && objHasCoreRelos(obj) {
		return true
	}
	if ksymsNeedVmlinuxBTF(obj) {
		return true
	}
	for _, p := range obj.programs {
		if p.loadStrategy != BPF_PROG_LOAD_STRATEGY_DISABLED && progNeedsVmlinuxBTF(p) {
			return true
		}
	}
	return slices.ContainsFunc(obj.maps, bpfMapIsStructOps)
}

// objHasCoreRelos reports whether obj has CO-RE relocation records: a
// .BTF.ext the open kept whose CO-RE subsection holds any. Every section
// of the subsection holds at least one record, so it has records exactly
// when libbpf's core_relo_info.len is not 0.
func objHasCoreRelos(obj *BpfObject) bool {
	if obj.btf == nil || obj.elf == nil || len(obj.elf.BTFExt) == 0 {
		return false
	}
	ext, err := btf.ParseExt(obj.elf.BTFExt, obj.btf)
	return err == nil && hasCoreRelos(ext)
}

// progNeedsVmlinuxBTF reports whether p attaches to a kernel BTF type: a
// struct_ops or LSM program, or a tracing program that does not attach to
// another BPF program.
func progNeedsVmlinuxBTF(p *BpfProgram) bool {
	switch p.progType {
	case BPF_PROG_TYPE_STRUCT_OPS, BPF_PROG_TYPE_LSM:
		return true
	case BPF_PROG_TYPE_TRACING:
		return p.attachProgFD == 0
	}
	return false
}

// forceVmlinuxBTF gives obj the running kernel's BTF unless it has it, as
// vmlinuxBTF finds it: from /sys/kernel/btf/vmlinux or, when that is
// missing, from the first vmlinux image on disk that parses, printing
// libbpf's warnings each time an object takes it. A failed lookup returns
// as vmlinuxBTFLoadError describes.
func forceVmlinuxBTF(obj *BpfObject) error {
	if obj.btfVmlinux != nil {
		return nil
	}
	spec, err := vmlinuxBTF()
	if err != nil {
		return vmlinuxBTFLoadError(err)
	}
	obj.btfVmlinux = spec
	return nil
}

// vmlinuxBTFLoadError returns err, a failed kernel BTF lookup, as the
// object's load fails with it: its errno, ESRCH when no image parses, with
// the lookup's message and libbpf's "Error loading vmlinux BTF: <errstr>"
// in the log, neither printed.
func vmlinuxBTFLoadError(err error) error {
	var e *Error
	if errors.As(err, &e) {
		e.Op = "bpf_object__load_vmlinux_btf"
		e.Log += fmt.Sprintf("\nError loading vmlinux BTF: %s", libbpfErrstr(e.Errno))
	}
	return err
}

// btfModAllowed reports whether the module name is in allow, the object's
// copy of BpfObjectOpenOpts.BtfModuleAllowlist, as libbpf's
// is_btf_mod_allowed does: a nil list allows every module, and any other
// list exactly the names it holds, none for an empty one.
func btfModAllowed(allow []string, name string) bool {
	return allow == nil || slices.Contains(allow, name)
}

// btfIDOpts carries the command's open_flags and BPF token for the BTF id
// iteration and opening, as libbpf's get-next-id and fd-by-id options do.
type btfIDOpts struct {
	openFlags uint32
	tokenFD   int
}

// loadModuleBTFs fills obj's module BTF registry once: every kernel BTF
// object, in BTF id order, that is a module's and that the object's module
// allowlist allows, with its descriptor kept open and its types parsed from
// /sys/kernel/btf/<module> on top of obj.btfVmlinux, which the caller must
// have loaded. With a nil allowlist every module is kept; an empty one
// leaves the registry empty without listing a BTF object, and any other
// skips a module whose name is not in it, before its BTF file is read,
// and ends the walk once the registry holds as many modules as the list has
// names, as libbpf's load_module_btfs does. The iteration and the opening of
// each object send obj's token when it has one, so a user namespace that
// delegated the BPF filesystem can read them; a kernel without module BTF,
// or a caller not allowed to list BTF objects, leaves the registry empty,
// as does a kernel that refuses the token for these commands. A BTF object
// or module that goes away while the registry is read is skipped. Any other
// failure is returned, and the registry keeps the modules read before it.
// closeModuleBTFs releases the registry.
func loadModuleBTFs(obj *BpfObject) error {
	if obj.btfModulesLoaded {
		return nil
	}
	obj.btfModulesLoaded = true
	if !kernelSupports(obj, &featModuleBTF) {
		return nil
	}
	allow := obj.btfModuleAllowlist
	if allow != nil && len(allow) == 0 {
		return nil
	}

	tokenFD := obj.token()
	opts := btfIDOpts{tokenFD: tokenFD}
	if tokenFD != 0 {
		opts.openFlags = sys.BPF_F_TOKEN_FD
	}

	var id uint32
	for {
		next, err := sys.BtfGetNextIDOpts(id, opts.openFlags, opts.tokenFD)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPERM) {
			return nil
		}
		if errors.Is(err, unix.EINVAL) && opts.tokenFD != 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to iterate BTF objects: %w", err)
		}
		id = next

		mod, skip, err := openModuleBTF(id, obj.btfVmlinux, allow, opts)
		if err != nil {
			if errors.Is(err, unix.EPERM) {
				return nil
			}
			return err
		}
		if skip {
			continue
		}
		obj.btfModules = append(obj.btfModules, mod)
		if allow != nil && len(obj.btfModules) == len(allow) {
			return nil
		}
	}
}

// openModuleBTF opens the BTF object id with opts and returns it when it is
// a module BTF that allow allows, as btfModAllowed describes. skip is set for
// a BTF that is gone, user space BTF and vmlinux, for a module allow leaves
// out, which is skipped after its BTF info is read and before its file is,
// and for a module whose /sys/kernel/btf file is gone.
func openModuleBTF(id uint32, vmlinux *btf.Spec, allow []string, opts btfIDOpts) (moduleBTF, bool, error) {
	fd, err := sys.BtfGetFDByIDOpts(id, opts.openFlags, opts.tokenFD)
	if errors.Is(err, unix.ENOENT) {
		return moduleBTF{}, true, nil
	}
	if err != nil {
		return moduleBTF{}, false, fmt.Errorf("failed to get BTF object #%d FD: %w", id, err)
	}

	info, err := sys.BtfInfoByFD(fd, nil, make([]byte, btfModuleNameLen))
	if err != nil {
		unix.Close(fd)
		return moduleBTF{}, false, fmt.Errorf("failed to get BTF object #%d info: %w", id, err)
	}
	if !info.KernelBtf || info.Name == "vmlinux" || !btfModAllowed(allow, info.Name) {
		unix.Close(fd)
		return moduleBTF{}, true, nil
	}

	spec, err := loadModuleBTFFile(info.Name, vmlinux)
	if err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.ENOENT) {
			return moduleBTF{}, true, nil
		}
		return moduleBTF{}, false, fmt.Errorf("failed to load module [%s]'s BTF object #%d: %w", info.Name, id, err)
	}
	return moduleBTF{spec: spec, name: info.Name, id: id, fd: fd}, false, nil
}

// closeModuleBTFs releases the module BTFs, the vmlinux BTF and the fd
// array once the programs are loaded or an attach no longer needs them; the
// kernel keeps its own references.
func (obj *BpfObject) closeModuleBTFs() {
	for _, mod := range obj.btfModules {
		unix.Close(mod.fd)
	}
	obj.btfModules = nil
	obj.btfModulesLoaded = false
	obj.btfVmlinux = nil
	obj.fdArray = nil
}
