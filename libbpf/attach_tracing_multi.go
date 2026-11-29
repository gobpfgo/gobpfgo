// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__attach_tracing_multi, attach_tracing_multi, collect_func_ids_by_glob, collect_btf_func_ids_by_glob, btf_type_is_traceable_func, btf_get_type_size, btf_type_is_modifier

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"
	"strings"

	"github.com/gobpfgo/gobpfgo/internal/btf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// maxBpfFuncArgs is the most arguments a function a tracing program
// attaches to may take.
const maxBpfFuncArgs = 12

// maxResolveDepth bounds the chain of modifiers and typedefs
// btfGetTypeSize follows.
const maxResolveDepth = 32

// btfPointerSize is the pointer size of the kernel BTF, which the port only
// reads on 64-bit architectures.
const btfPointerSize = 8

// btfMaxTraceArgSize is the largest argument, a struct passed in two
// registers, a tracing program can read.
const btfMaxTraceArgSize = 16

// BpfTracingMultiOpts are the optional settings of
// BpfProgramAttachTracingMulti. IDs are the BTF type ids of the functions to
// attach to, in the BTF the program was loaded against: vmlinux, or the
// module its section names. Cookies, when non-nil, has one entry per id,
// which the program reads with bpf_get_attach_cookie.
type BpfTracingMultiOpts struct {
	IDs     []uint32
	Cookies []uint64
}

// BpfProgramAttachTracingMulti attaches a loaded fentry.multi, fexit.multi
// or fsession.multi program, or a sleepable form, to several kernel
// functions through one tracing multi link of the program's expected attach
// type, and returns a link the caller destroys. The functions are pattern or
// opts.IDs, never both.
//
// pattern is a function name in which '*' matches any run of characters and
// '?' any one character, or "module:pattern" for the functions of a loaded
// module. It is matched against the BTF FUNC types in type id order: the
// vmlinux BTF for a plain pattern, the module's BTF, its vmlinux base types
// included, for a module pattern. Only the functions a tracing program can
// read are kept: at most 12 arguments, none variadic, void or of a size
// other than 1 to 16 bytes, and no struct or union return. The ids are
// collected from the object's vmlinux BTF and module registry, which are
// released again before the call returns.
//
// It returns EINVAL for a nil or unloaded program, for opts.IDs that is
// non-nil and empty, for a pattern with opts.IDs or opts.Cookies, for
// neither a pattern nor opts.IDs, for opts.Cookies of another length than
// opts.IDs, for a module that is not loaded, for a plain pattern on a
// program loaded against a module and for a pattern that matches no
// traceable function. A kernel without the attach type returns its errno,
// such as EINVAL before Linux 7.2, and a kernel without the ftrace direct
// calls the link needs returns EOPNOTSUPP. An empty pattern is the same as
// none.
func BpfProgramAttachTracingMulti(prog *BpfProgram, pattern string, opts *BpfTracingMultiOpts) (*BpfLink, error) {
	const op = "bpf_program__attach_tracing_multi"
	if err := checkAttachProgram(prog, op); err != nil {
		return nil, err
	}
	tm, err := tracingMultiLink(prog, pattern, opts)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Log: err.Error()}
	}

	attr := &sys.LinkCreateAttr{
		ProgFD:     uint32(prog.fd),
		AttachType: uint32(prog.expectedAttachType),
	}
	fd, err := sys.LinkCreateTracingMulti(attr, tm)
	if err != nil {
		return nil, &Error{Op: op, Errno: errnoFromError(err), Log: fmt.Sprintf("prog '%s': failed to attach: %v", prog.name, err)}
	}
	return &BpfLink{fd: fd, perfFD: -1}, nil
}

// tracingMultiLink checks the inputs of BpfProgramAttachTracingMulti in
// libbpf's order and returns the link's ids and cookies, collecting the ids
// of pattern with collectFuncIDsByGlob.
func tracingMultiLink(prog *BpfProgram, pattern string, opts *BpfTracingMultiOpts) (*sys.LinkTracingMulti, error) {
	var ids []uint32
	var cookies []uint64
	if opts != nil {
		ids, cookies = opts.IDs, opts.Cookies
	}
	switch {
	case (ids != nil) != (len(ids) > 0):
		return nil, fmt.Errorf("%w: empty ids", unix.EINVAL)
	case pattern != "" && (ids != nil || cookies != nil):
		return nil, fmt.Errorf("%w: a pattern cannot be combined with ids or cookies", unix.EINVAL)
	case pattern == "" && ids == nil:
		return nil, fmt.Errorf("%w: a pattern or ids are required", unix.EINVAL)
	}

	if pattern != "" {
		var err error
		ids, err = collectFuncIDsByGlob(prog, pattern)
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("%w: pattern '%s' matches no traceable function", unix.EINVAL, pattern)
		}
	}
	if cookies != nil && len(cookies) != len(ids) {
		return nil, fmt.Errorf("%w: %d cookies for %d ids", unix.EINVAL, len(cookies), len(ids))
	}
	return &sys.LinkTracingMulti{IDs: ids, Cookies: cookies}, nil
}

// collectFuncIDsByGlob returns the ids of the traceable functions pattern
// matches for prog: in the BTF of the module a "module:pattern" names, the
// text before the first ':' matched exactly and the rest the pattern, or in
// the vmlinux BTF. It loads the object's vmlinux BTF and module registry and
// releases them before it returns, unless the object keeps them for a
// MANUAL program, as cleanupKernelBTFs describes. A module that is not
// loaded, and a plain pattern for a program loaded against a module, are
// EINVAL; a missing vmlinux BTF is forceVmlinuxBTF's error.
func collectFuncIDsByGlob(prog *BpfProgram, pattern string) ([]uint32, error) {
	obj := prog.obj
	if obj == nil {
		return nil, fmt.Errorf("%w: prog '%s' has no object", unix.EINVAL, prog.name)
	}
	if err := forceVmlinuxBTF(obj); err != nil {
		return nil, err
	}
	defer obj.cleanupKernelBTFs()

	spec := obj.btfVmlinux
	if _, funcs, ok := strings.Cut(pattern, ":"); ok {
		mod := findAttachModule(obj, pattern)
		if mod == nil {
			return nil, fmt.Errorf("%w: no loaded module BTF for '%s'", unix.EINVAL, pattern)
		}
		spec, pattern = mod.spec, funcs
	} else if prog.attachBTFObjFD != 0 {
		return nil, fmt.Errorf("%w: prog '%s' is loaded for a module, pattern '%s' names none", unix.EINVAL, prog.name, pattern)
	}
	return collectBtfFuncIDsByGlob(spec, pattern), nil
}

// collectBtfFuncIDsByGlob returns, in type id order from id 1, so through
// the base types of a split BTF first, the ids of the FUNC types of spec
// whose names match pattern and that btfTypeIsTraceableFunc accepts.
func collectBtfFuncIDsByGlob(spec *btf.Spec, pattern string) []uint32 {
	var ids []uint32
	for id, n := uint32(1), spec.TypeCnt(); id < n; id++ {
		if spec.TypeKind(id) != btf.KindFunc || !globMatch(spec.TypeName(id), pattern) {
			continue
		}
		if btfTypeIsTraceableFunc(spec, spec.Type(id)) {
			ids = append(ids, id)
		}
	}
	return ids
}

// btfTypeIsTraceableFunc reports whether t is a FUNC of spec that a tracing
// program can attach to: its FUNC_PROTO takes at most maxBpfFuncArgs
// arguments, the last of which is not variadic, each of a size from 1 to 16
// bytes after modifiers and typedefs, and it does not return a struct or a
// union. A type btfGetTypeSize cannot size, such as a float or an array,
// is not traceable.
func btfTypeIsTraceableFunc(spec *btf.Spec, t *btf.Type) bool {
	if t.Kind != btf.KindFunc {
		return false
	}
	proto, err := spec.TypeByID(t.SizeOrType)
	if err != nil || proto.Kind != btf.KindFuncProto {
		return false
	}
	nargs := len(proto.Params)
	if nargs > maxBpfFuncArgs {
		return false
	}

	size, ret := btfGetTypeSize(spec, proto.SizeOrType)
	if size < 0 || ret.Kind == btf.KindStruct || ret.Kind == btf.KindUnion {
		return false
	}
	for i, param := range proto.Params {
		if i == nargs-1 && param.Type == 0 {
			return false
		}
		size, _ := btfGetTypeSize(spec, param.Type)
		if size <= 0 || size > btfMaxTraceArgSize {
			return false
		}
	}
	return true
}

// btfGetTypeSize returns the size of the type id of spec once modifiers and
// typedefs are skipped, and that type: 0 and void for id 0, the pointer
// size for a pointer, and the byte size of an integer, enum, struct or
// union. Any other type, a missing one, or more than maxResolveDepth
// modifiers, is -1, returned with void.
func btfGetTypeSize(spec *btf.Spec, id uint32) (int, *btf.Type) {
	void, _ := spec.TypeByID(0)
	if id == 0 {
		return 0, void
	}
	t, err := spec.TypeByID(id)
	i := 0
	for ; i < maxResolveDepth && err == nil && btfTypeIsModifier(t); i++ {
		t, err = spec.TypeByID(t.SizeOrType)
	}
	if err != nil || i == maxResolveDepth {
		return -1, void
	}
	switch t.Kind {
	case btf.KindPtr:
		return btfPointerSize, t
	case btf.KindInt, btf.KindEnum, btf.KindEnum64, btf.KindStruct, btf.KindUnion:
		return int(t.SizeOrType), t
	}
	return -1, t
}

// btfTypeIsModifier reports whether t is a typedef or a const, volatile,
// restrict or type tag modifier.
func btfTypeIsModifier(t *btf.Type) bool {
	switch t.Kind {
	case btf.KindTypedef, btf.KindVolatile, btf.KindConst, btf.KindRestrict, btf.KindTypeTag:
		return true
	}
	return false
}

// attachTracingMultiSection attaches prog through its fentry.multi,
// fexit.multi or fsession.multi section, or a sleepable form, which matched
// the definition def: the section target is a pattern for
// BpfProgramAttachTracingMulti, cut at the first byte outside
// [a-zA-Z0-9_.*?:], with nil options. A bare section has no automatic attach
// and returns EOPNOTSUPP, and a target that starts with another byte
// returns EINVAL; op names the automatic attach in those errors.
func attachTracingMultiSection(prog *BpfProgram, def secDef, op string) (*BpfLink, error) {
	target, bare := def.target(prog.sectionName)
	if bare {
		return nil, attachErr(op, unix.EOPNOTSUPP)
	}
	pattern := cutSectionPattern(target, ":")
	if pattern == "" {
		return nil, &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("tracing multi pattern is invalid: %s", target)}
	}
	return BpfProgramAttachTracingMulti(prog, pattern, nil)
}
