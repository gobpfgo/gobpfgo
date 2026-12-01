// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/btf.c
// libbpf-source: src/features.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: load_module_btfs, is_btf_mod_allowed, btf__load_vmlinux_btf, bpf_object__load_vmlinux_btf, bpf_object_cleanup_btf, probe_module_btf, obj_needs_vmlinux_btf, prog_needs_vmlinux_btf, map_needs_vmlinux_btf

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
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
// does; the relocation then reads its targets on its own.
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

// forceVmlinuxBTF gives obj the running kernel's BTF unless it has it. The
// BTF is the process-wide parse of vmlinuxBTF, which is read-only. A kernel
// without /sys/kernel/btf/vmlinux prints libbpf's warning, as
// warnVmlinuxBTFMissing describes, and returns ESRCH with that text in the
// log; the vmlinux image fallbacks are not searched.
func forceVmlinuxBTF(obj *BpfObject) error {
	if obj.btfVmlinux != nil {
		return nil
	}
	if _, err := os.Stat(vmlinuxBTFPath); err != nil {
		warnVmlinuxBTFMissing()
		return &Error{
			Op:    "bpf_object__load_vmlinux_btf",
			Errno: unix.ESRCH,
			Log:   fmt.Sprintf("kernel BTF is missing at '%s', was CONFIG_DEBUG_INFO_BTF enabled?", vmlinuxBTFPath),
		}
	}
	spec, err := vmlinuxBTF()
	if err != nil {
		return &Error{Op: "bpf_object__load_vmlinux_btf", Errno: errnoFromError(err), Log: err.Error()}
	}
	obj.btfVmlinux = spec
	return nil
}

// warnVmlinuxBTFMissing prints libbpf's warning for a kernel without BTF at
// its sysfs path, which btf__load_vmlinux_btf prints before it searches the
// vmlinux images on disk. The port does not search them, so its caller fails
// next; libbpf's "failed to find valid kernel BTF", which ends that search,
// is not printed.
func warnVmlinuxBTFMissing() {
	prWarn("kernel BTF is missing at '%s', was CONFIG_DEBUG_INFO_BTF enabled?\n", vmlinuxBTFPath)
}

// btfModAllowed reports whether the module name is in allow, the object's
// copy of BpfObjectOpenOpts.BtfModuleAllowlist, as libbpf's
// is_btf_mod_allowed does: a nil list allows every module, and any other
// list exactly the names it holds, none for an empty one.
func btfModAllowed(allow []string, name string) bool {
	return allow == nil || slices.Contains(allow, name)
}

// loadModuleBTFs fills obj's module BTF registry once: every kernel BTF
// object, in BTF id order, that is a module's and that the object's module
// allowlist allows, with its descriptor kept open and its types parsed from
// /sys/kernel/btf/<module> on top of obj.btfVmlinux, which the caller must
// have loaded. With a nil allowlist every module is kept; an empty one
// leaves the registry empty without listing a BTF object, and any other
// skips a module whose name is not in it, before its BTF file is read,
// and ends the walk once the registry holds as many modules as the list has
// names, as libbpf's load_module_btfs does. A kernel without module BTF,
// or a caller not allowed to list BTF objects, leaves the registry empty,
// and a BTF object or module that goes away while the registry is read is
// skipped. Any other failure is returned, and the registry keeps the
// modules read before it. closeModuleBTFs releases the registry.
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

	var id uint32
	for {
		next, err := sys.BtfGetNextID(id)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPERM) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to iterate BTF objects: %w", err)
		}
		id = next

		mod, skip, err := openModuleBTF(id, obj.btfVmlinux, allow)
		if err != nil {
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

// openModuleBTF opens the BTF object id and returns it when it is a module
// BTF that allow allows, as btfModAllowed describes. skip is set for a BTF
// that is gone, user space BTF and vmlinux, for a module allow leaves out,
// which is skipped after its BTF info is read and before its file is, and
// for a module whose /sys/kernel/btf file is gone.
func openModuleBTF(id uint32, vmlinux *btf.Spec, allow []string) (mod moduleBTF, skip bool, err error) {
	fd, err := sys.BtfGetFDByID(id)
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
