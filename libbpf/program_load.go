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
// '!' or set with BpfProgramSetLoadStrategy, after BpfObjectLoad loaded its
// object and skipped it. It sends the code that load relocated for the
// program, against the object's maps, BTF and kernel BTFs, which the object
// keeps open for its MANUAL programs, and records the descriptor, which
// BpfObjectClose closes. A load the kernel refuses leaves descriptor -1 and
// can be tried again.
//
// It returns EINVAL for a nil program, a program whose object is closed, has
// not been loaded or failed its load, a subprogram and a program that is not
// MANUAL, and EBUSY for a program that is already loaded. The load itself
// fails as BpfObjectLoad would for the program: EINVAL for a program
// without a type, the error of the attach target lookup, or the kernel's
// errno with the verifier log.
func BpfProgramLoad(p *BpfProgram) error {
	const op = "bpf_program__load"

	if p == nil || p.obj == nil || p.obj.closed {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	obj := p.obj
	if !obj.attempted {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': object '%s' is not loaded", p.name, obj.name)}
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
	return loadProgram(obj, p.loadCode, append([]byte(obj.license), 0), nil)
}

// prepareProgLoad does what a program's section asks of its load: a USDT
// program gets the uprobe multi expected attach type when the kernel has
// that link, so BpfProgramAttachUsdt can use it; a fentry, fexit, LSM,
// tp_btf, iterator or freplace program gets the BTF id of its attach
// target, as resolveAttachBTFID describes; and a tracing multi program the
// BTF object of its module, as tracingMultiModFD describes. A program
// without a section definition, because none matched its section or
// BpfProgramSetType dropped it, is loaded as it is.
func prepareProgLoad(p *BpfProgram) error {
	if p.secDef == nil {
		return nil
	}
	if p.usdt && featUprobeMultiLink.supported() {
		p.expectedAttachType = BPF_TRACE_UPROBE_MULTI
	}
	if err := resolveAttachBTFID(p); err != nil {
		return err
	}
	return tracingMultiModFD(p)
}
