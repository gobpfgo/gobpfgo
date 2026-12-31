// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/btf.c
// libbpf-commit: cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5
// libbpf-symbols: find_ksym_btf_id, btf_is_kfunc_candidate, find_kfunc_btf_id, bpf_object__resolve_ksym_var_btf_id, bpf_object__resolve_ksym_func_btf_id, bpf_object__resolve_ksyms_btf_id, btf_find_by_name_kind

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"syscall"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"golang.org/x/sys/unix"
)

// enotuniq is the kernel's ENOTUNIQ, defined in asm-generic/errno.h; its
// value is 76 on every Linux architecture. A kfunc extern with more than one
// compatible prototype in the kernel fails with it, weak or not.
const enotuniq = syscall.Errno(76)

// ksymsNeedVmlinuxBTF reports whether a typed .ksyms extern needs the kernel
// BTF to resolve.
func ksymsNeedVmlinuxBTF(obj *BpfObject) bool {
	for i := range obj.externs {
		if obj.externs[i].typ == extKsym && obj.externs[i].ksym.typeID != 0 {
			return true
		}
	}
	return false
}

// findByNameKind returns the first type named name of kind kind with an ID
// from start on, or 0. void is never looked up and is reported as 0 too.
func findByNameKind(spec *btf.Spec, start uint32, name string, kind btf.Kind) uint32 {
	if kind == btf.KindVoid || name == "void" {
		return 0
	}
	for id, n := start, spec.TypeCnt(); id < n; id++ {
		if spec.TypeKind(id) == kind && spec.TypeName(id) == name {
			return id
		}
	}
	return 0
}

// findKsymBtfID returns the ID of the kernel VAR or FUNC named name: in the
// vmlinux BTF, or in the first module BTF that defines it among its own
// types. It returns the BTF it found the type in and the module, nil for
// vmlinux. A missing type is ESRCH; an error loading the module BTFs is
// returned as is.
func findKsymBtfID(obj *BpfObject, name string, kind btf.Kind) (uint32, *btf.Spec, *moduleBTF, error) {
	if id := findByNameKind(obj.btfVmlinux, 1, name, kind); id != 0 {
		return id, obj.btfVmlinux, nil, nil
	}
	if err := loadModuleBTFs(obj); err != nil {
		return 0, nil, nil, err
	}
	for i := range obj.btfModules {
		mod := &obj.btfModules[i]
		if id := findByNameKind(mod.spec, mod.spec.StartID(), name, kind); id != 0 {
			return id, mod.spec, mod, nil
		}
	}
	return 0, nil, nil, unix.ESRCH
}

// resolveKsymsBtfID resolves every typed .ksyms extern against the kernel
// BTF: a variable to its VAR, a function to its FUNC. The kernel BTF must
// have been loaded into obj.btfVmlinux; without it the result is ESRCH.
func resolveKsymsBtfID(obj *BpfObject) error {
	if obj.btfVmlinux == nil {
		return fmt.Errorf("kernel BTF is not loaded: %w", unix.ESRCH)
	}
	for i := range obj.externs {
		ext := &obj.externs[i]
		if ext.typ != extKsym || ext.ksym.typeID == 0 {
			continue
		}
		t, err := obj.btf.TypeByID(ext.btfID)
		if err != nil {
			return err
		}
		if t.Kind == btf.KindVar {
			err = resolveKsymVarBtfID(obj, ext)
		} else {
			err = resolveKsymFuncBtfID(obj, ext)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// resolveKsymVarBtfID finds the kernel VAR of the typed variable ext and
// checks that its type, after modifiers and typedefs, is compatible with the
// local one. A weak variable the kernel does not have stays unset; a strong
// one, or an incompatible type, is an error.
func resolveKsymVarBtfID(obj *BpfObject, ext *externDesc) error {
	id, kernel, mod, err := findKsymBtfID(obj, ext.name, btf.KindVar)
	if err != nil {
		if errors.Is(err, unix.ESRCH) && ext.isWeak {
			return nil
		}
		return fmt.Errorf("extern (var ksym) '%s': not found in kernel BTF: %w", ext.name, err)
	}

	targVar, err := kernel.TypeByID(id)
	if err != nil {
		return err
	}
	targType, targTypeID := skipModsAndTypedefs(kernel, targVar.SizeOrType)
	if ok, _ := btf.TypesAreCompat(obj.btf, ext.ksym.typeID, kernel, targTypeID); !ok {
		localType, _ := obj.btf.TypeByID(ext.ksym.typeID)
		return fmt.Errorf("extern (var ksym) '%s': incompatible types, expected [%d] %s %s, but kernel has [%d] %s %s: %w",
			ext.name, ext.ksym.typeID, kindName(localType), typeName(localType),
			targTypeID, kindName(targType), typeName(targType), unix.EINVAL)
	}

	ext.isSet = true
	ext.ksym.kernelBtfObjFD = 0
	if mod != nil {
		ext.ksym.kernelBtfObjFD = mod.fd
	}
	ext.ksym.kernelBtfID = id
	return nil
}

// kfuncCandidate reports whether t is a FUNC of the family ext.name declares:
// its name starts with the essential prefix of that name and has the same
// essential length, so foo___v1 and foo are candidates of the declaration
// foo___v2 while foobar is not. nameLen is bpfCoreEssentialNameLen(ext.name)
// and prefix its first nameLen bytes.
func kfuncCandidate(t *btf.Type, prefix string, nameLen int) bool {
	if t.Kind != btf.KindFunc || !strings.HasPrefix(t.Name, prefix) {
		return false
	}

	return bpfCoreEssentialNameLen(t.Name) == nameLen
}

// findKfuncBtfID searches vmlinux BTF, or the module BTFs when modules is
// set, for a kfunc whose prototype matches ext's local one. The first
// candidate that matches wins and its ID and module come back; a second
// compatible candidate is enotuniq, because ambiguity is not absence. When no
// scanned BTF holds a candidate of the name at all the result is ESRCH, and
// when candidates exist but none of their prototypes matches it is EINVAL.
func findKfuncBtfID(obj *BpfObject, ext *externDesc, modules bool) (uint32, *moduleBTF, error) {
	nameLen := bpfCoreEssentialNameLen(ext.name)
	prefix := ext.name[:nameLen]

	nrSpecs := 1
	if modules {
		nrSpecs = len(obj.btfModules)
	}

	// The first compatible candidate wins; nrCands tells an absent family
	// from one whose prototypes all miss.
	var (
		kfuncID uint32
		resMod  *moduleBTF
		nrCands int
	)
	for i := 0; i < nrSpecs; i++ {
		spec, start := obj.btfVmlinux, uint32(1)
		mod := (*moduleBTF)(nil)
		if modules {
			mod = &obj.btfModules[i]
			spec, start = mod.spec, mod.spec.StartID()
		}

		for id, n := start, spec.TypeCnt(); id < n; id++ {
			t := spec.Type(id)
			if t == nil || !kfuncCandidate(t, prefix, nameLen) {
				continue
			}

			nrCands++
			if !btf.KfuncProtoMatch(obj.btf, ext.ksym.typeID, spec, t.SizeOrType) {
				continue
			}

			if kfuncID != 0 {
				return 0, nil, enotuniq
			}

			kfuncID = id
			resMod = mod
		}
	}

	if nrCands == 0 {
		return 0, nil, unix.ESRCH
	}

	if kfuncID == 0 {
		return 0, nil, unix.EINVAL
	}

	return kfuncID, resMod, nil
}

// resolveKsymFuncBtfID finds the kernel FUNC of the kfunc ext and checks that
// its prototype matches the local one, over every candidate of the name's
// family in vmlinux and then in the modules. As CO-RE relocations do, it
// searches the modules only when vmlinux holds no candidate at all: a family
// in vmlinux whose prototypes none matches fails the extern instead of
// looking elsewhere. A weak kfunc stays unset when the kernel lacks its name
// or none of the candidates matches; more than one compatible prototype is an
// error even for a weak kfunc, because ambiguity is not absence. A kfunc in a
// module takes the next slot of the fd array for the module's descriptor,
// slot 0 standing for vmlinux.
func resolveKsymFuncBtfID(obj *BpfObject, ext *externDesc) error {
	id, mod, err := findKfuncBtfID(obj, ext, false)
	if errors.Is(err, unix.ESRCH) {
		if loadErr := loadModuleBTFs(obj); loadErr != nil {
			return loadErr
		}

		id, mod, err = findKfuncBtfID(obj, ext, true)
	}

	switch {
	case errors.Is(err, unix.ESRCH):
		if ext.isWeak {
			return nil
		}

		return fmt.Errorf("extern (func ksym) '%s': not found in kernel or module BTFs: %w", ext.name, err)
	case errors.Is(err, unix.EINVAL):
		if ext.isWeak {
			return nil
		}

		return fmt.Errorf("extern (func ksym) '%s': no compatible prototype in kernel or module BTFs: %w", ext.name, err)
	case errors.Is(err, enotuniq):
		return fmt.Errorf("extern (func ksym) '%s': more than one compatible prototype in kernel or module BTFs: %w", ext.name, err)
	case err != nil:
		return err
	}

	if mod != nil && mod.fdArrayIdx == 0 {
		if err := addFdArraySlot(obj, mod, ext.name); err != nil {
			return err
		}
	}

	ext.isSet = true
	ext.ksym.kernelBtfID = id
	ext.ksym.btfFdIdx = 0
	ext.ksym.kernelBtfObjFD = 0
	if mod != nil {
		ext.ksym.btfFdIdx = int16(mod.fdArrayIdx)
		ext.ksym.kernelBtfObjFD = mod.fd
	}

	return nil
}

// addFdArraySlot puts the descriptor of mod into the next slot of the
// object's fd array; slot 0 stays empty for vmlinux. The slot index must fit
// the 16-bit instruction offset, so the array holds at most 32767 slots.
func addFdArraySlot(obj *BpfObject, mod *moduleBTF, extName string) error {
	if len(obj.fdArray) == math.MaxInt16 {
		return fmt.Errorf("extern (func ksym) '%s': module BTF fd index %d too big to fit in bpf_insn offset: %w",
			extName, mod.fdArrayIdx, unix.E2BIG)
	}
	if len(obj.fdArray) == 0 {
		obj.fdArray = []int32{0}
	}
	mod.fdArrayIdx = len(obj.fdArray)
	obj.fdArray = append(obj.fdArray, int32(mod.fd))
	return nil
}

// fdArrayBytes encodes the object's fd array for BPF_PROG_LOAD, or returns
// nil when no kfunc call needs it.
func fdArrayBytes(obj *BpfObject) []byte {
	if len(obj.fdArray) == 0 {
		return nil
	}
	buf := make([]byte, 0, 4*len(obj.fdArray))
	for _, fd := range obj.fdArray {
		buf = binary.NativeEndian.AppendUint32(buf, uint32(fd))
	}
	return buf
}

// kindName names the kind of t for a diagnostic, or "unknown" for nil.
func kindName(t *btf.Type) string {
	if t == nil {
		return "unknown"
	}
	return t.Kind.String()
}

// typeName returns the name of t for a diagnostic, or "" for nil.
func typeName(t *btf.Type) string {
	if t == nil {
		return ""
	}
	return t.Name
}
