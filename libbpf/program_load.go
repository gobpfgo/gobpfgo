// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__load, libbpf_prepare_prog_load

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// BpfProgramLoad loads a MANUAL program, one in a section that starts with
// '!' or set with BpfProgramSetLoadStrategy, once BpfObjectPrepare or
// BpfObjectLoad prepared its object; BpfObjectLoad skips such a program,
// before or after it. It sends the code the prepare relocated for the
// program, or what BpfProgramSetInsns set since, against the object's maps,
// BTF and kernel BTFs, which the object keeps open for its MANUAL programs,
// with the program's log level and buffer, as BpfObjectLoad does, and
// records the descriptor, which BpfObjectClose closes. A load the kernel
// refuses leaves descriptor -1 and can be tried again.
//
// It returns EINVAL for a nil program, a program whose object is closed, is
// not prepared or failed its prepare or load, a subprogram and a program
// that is not MANUAL, and EBUSY for a program that is already loaded. The
// load itself fails as BpfObjectLoad would for the program, with the
// bpf_program__load op where BpfObjectLoad's would be bpf_object__load:
// EINVAL for a program without a type or without instructions, the error of
// the attach target lookup, or the kernel's errno with the verifier log.
func BpfProgramLoad(p *BpfProgram) error {
	const op = "bpf_program__load"

	if p == nil || p.obj == nil || p.obj.closed {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	obj := p.obj
	if obj.state < objPrepared {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': object '%s' is not prepared", p.name, obj.name)}
	}
	if progIsSubprog(obj, p) || p.loadStrategy != BPF_PROG_LOAD_STRATEGY_MANUAL {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': not a manually loaded program", p.name)}
	}
	if p.fd >= 0 {
		return &Error{Op: op, Errno: unix.EBUSY, Log: fmt.Sprintf("prog '%s': already loaded", p.name)}
	}
	if p.loadCode == nil {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': object '%s' failed to load", p.name, obj.name)}
	}
	return callerOp(loadProgram(obj, p.loadCode, append([]byte(obj.license), 0)), op)
}

// prepareProgLoad does what a program's section asks of its load: a USDT
// program gets the uprobe multi expected attach type when the kernel has
// that link, so BpfProgramAttachUsdt can use it; a fentry, fexit, LSM,
// tp_btf, iterator or freplace program gets the BTF id of its attach
// target, as resolveAttachBTFID describes; and a tracing multi program the
// BTF object of its module, as tracingMultiModFD describes. A program
// without a SEC table entry, because none matched its section, a custom
// handler did or BpfProgramSetType dropped it, is loaded as it is; a
// handler's ProgPrepareLoadFn runs later, on the built attributes.
func prepareProgLoad(p *BpfProgram) error {
	if p.secDef == nil {
		return nil
	}
	if p.usdt && kernelSupports(p.obj, &featUprobeMultiLink) {
		p.expectedAttachType = BPF_TRACE_UPROBE_MULTI
	}
	if err := resolveAttachBTFID(p); err != nil {
		return err
	}
	return tracingMultiModFD(p)
}
