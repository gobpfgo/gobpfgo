// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/libbpf.h
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__name, bpf_program__type, bpf_program__expected_attach_type, bpf_program__section_name, bpf_program__insn_cnt, bpf_program__insns, bpf_program__fd, enum bpf_prog_load_strategy, bpf_program__autoload, bpf_program__set_autoload, bpf_program__load_strategy, bpf_program__set_load_strategy, bpf_program__set_type, bpf_program__set_expected_attach_type, bpf_program__flags, bpf_program__set_flags, bpf_program__add_flags, bpf_program__clear_flags

package libbpf

import (
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/elf"
	"golang.org/x/sys/unix"
)

// BpfProgLoadStrategy says whether and when a program is loaded.
type BpfProgLoadStrategy uint32

// Program load strategies. A DISABLED program is not loaded. An AUTO program
// is loaded by BpfObjectLoad. A MANUAL program is relocated with its object
// by BpfObjectLoad and loaded only by BpfProgramLoad afterwards.
const (
	BPF_PROG_LOAD_STRATEGY_DISABLED BpfProgLoadStrategy = 0
	BPF_PROG_LOAD_STRATEGY_AUTO     BpfProgLoadStrategy = 1
	BPF_PROG_LOAD_STRATEGY_MANUAL   BpfProgLoadStrategy = 2
)

// BpfProgram is a program parsed from an object. It carries the section, type,
// attach type and instruction bytes; the load step adds the kernel descriptor.
//
// A program is one function of an executable section. A function in .text is
// a subprogram: the load appends it to every program that calls it and never
// loads it on its own.
type BpfProgram struct {
	// obj is the object the program belongs to. USDT attachment keeps its
	// spec ID state there.
	obj                *BpfObject
	name               string
	progType           BpfProgType
	expectedAttachType BpfAttachType
	progFlags          uint32
	usdt               bool
	// sectionName is the ELF section name without the '?' or '!' that may
	// start it, and loadStrategy what that prefix gave the program at open,
	// unless a setter changed it. secDef is the SEC table entry that
	// matched sectionName at open, or nil when none did or after
	// BpfProgramSetType changed the type; the load prepares a program and
	// BpfProgramAttach attaches it through that entry only. loadCode is the
	// code BpfObjectLoad relocated for a MANUAL program, which
	// BpfProgramLoad loads.
	sectionName  string
	loadStrategy BpfProgLoadStrategy
	secDef       *secDef
	loadCode     *progCode
	// attachBTF marks a program whose section target is a kernel BTF
	// function, and attachProg one whose target is a function of the BPF
	// program attachProgFD, a freplace program. attachTarget is the
	// section target; the load resolves it to attachBTFID, in the BTF
	// module attachBTFObjFD or 0 for vmlinux, unless
	// BpfProgramSetAttachTarget set the id. A tracing multi program gets
	// only attachBTFObjFD, from the module its section names. That
	// descriptor belongs to the object's module registry, which closes it
	// after the load; the number stays, so the attach can tell a program
	// loaded for a module. attachProgFD belongs to the caller of
	// BpfProgramSetAttachTarget.
	attachBTF      bool
	attachProg     bool
	attachTarget   string
	attachBTFID    uint32
	attachBTFObjFD int
	attachProgFD   int
	insns          []byte
	relocs         []elf.Reloc
	fd             int
	id             uint32
	xlatedInsnCnt  int
	jitedLen       uint32
	// secIdx is the index of the section that holds the program's
	// function, and secInsnOff and secInsnCnt are the function's first
	// instruction and length in it. relocs cover only that function, with
	// relocation offsets from its first instruction, and so does insns
	// until a load replaces a main program's insns with its final code.
	// symGlobal is set for a global or weak function, and markBtfStatic
	// when that function also has hidden or internal visibility, so the
	// load gives a subprogram's BTF FUNC static linkage.
	secIdx        int
	secInsnOff    int
	secInsnCnt    int
	symGlobal     bool
	markBtfStatic bool
	// exceptionCbIdx is the index in the object's programs of a main
	// program's exception callback, which the load appends to the
	// program's code, or -1. The load sets it.
	exceptionCbIdx int
}

// BpfProgramName returns the function name of the program.
func BpfProgramName(p *BpfProgram) string {
	if p == nil {
		return ""
	}
	return p.name
}

// BpfProgramTypeOf returns the program type from the SEC table, or the one
// BpfProgramSetType set. A program whose section no entry matches has
// BPF_PROG_TYPE_UNSPEC until BpfProgramSetType gives it one.
//
// The accessor has the Of suffix because BpfProgType is the Go type name. The
// value is the enum bpf_prog_type from linux/bpf.h.
func BpfProgramTypeOf(p *BpfProgram) BpfProgType {
	if p == nil {
		return 0
	}
	return p.progType
}

// BpfProgramExpectedAttachType returns the expected attach type from the SEC
// table, or BPF_ATTACH_TYPE_UNSPEC when the section does not need one, or
// the one BpfProgramSetExpectedAttachType set. A USDT program loaded on a
// kernel with uprobe multi links reports BPF_TRACE_UPROBE_MULTI after the
// load.
func BpfProgramExpectedAttachType(p *BpfProgram) BpfAttachType {
	if p == nil {
		return 0
	}
	return p.expectedAttachType
}

// BpfProgramSectionName returns the ELF section name, such as
// "kprobe/do_sys_open" or "tracepoint/syscalls/sys_enter_openat", without
// the '?' or '!' that may start it: the open strips that prefix, matches
// the rest against the SEC table and records the prefix as the load
// strategy, so SEC("?xdp") returns "xdp". Only the first byte is a prefix.
func BpfProgramSectionName(p *BpfProgram) string {
	if p == nil {
		return ""
	}
	return p.sectionName
}

// BpfProgramAutoload reports whether BpfObjectLoad loads the program, which
// is the case for the AUTO load strategy. A program in a section that starts
// with '?' opens with autoload off, and one that starts with '!' is loaded
// only by BpfProgramLoad, so both report false. A nil program reports false.
func BpfProgramAutoload(p *BpfProgram) bool {
	return p != nil && p.loadStrategy == BPF_PROG_LOAD_STRATEGY_AUTO
}

// BpfProgramSetAutoload makes BpfObjectLoad load the program, the AUTO load
// strategy, when autoload is true, and skips it, the DISABLED strategy,
// when it is false. It returns the errors of BpfProgramSetLoadStrategy.
func BpfProgramSetAutoload(p *BpfProgram, autoload bool) error {
	strategy := BPF_PROG_LOAD_STRATEGY_DISABLED
	if autoload {
		strategy = BPF_PROG_LOAD_STRATEGY_AUTO
	}
	return setLoadStrategy(p, strategy, "bpf_program__set_autoload")
}

// BpfProgramLoadStrategy returns the program's load strategy. A nil program
// returns BPF_PROG_LOAD_STRATEGY_DISABLED.
func BpfProgramLoadStrategy(p *BpfProgram) BpfProgLoadStrategy {
	if p == nil {
		return BPF_PROG_LOAD_STRATEGY_DISABLED
	}
	return p.loadStrategy
}

// BpfProgramSetLoadStrategy sets whether and when the program is loaded,
// before BpfObjectLoad. A DISABLED program is skipped by the load: its
// CO-RE relocations are not applied, its code is not relocated, and it
// keeps descriptor -1. An AUTO program is loaded by BpfObjectLoad. A MANUAL
// program is relocated by BpfObjectLoad and loaded by BpfProgramLoad.
//
// It returns EINVAL for a nil program, for a program whose object is closed
// or had BpfObjectLoad called on it, whether that load succeeded or not, for
// a strategy that is none of the three, and for MANUAL on a subprogram.
func BpfProgramSetLoadStrategy(p *BpfProgram, strategy BpfProgLoadStrategy) error {
	return setLoadStrategy(p, strategy, "bpf_program__set_load_strategy")
}

// setLoadStrategy sets p's load strategy for the setter op; see
// BpfProgramSetLoadStrategy.
func setLoadStrategy(p *BpfProgram, strategy BpfProgLoadStrategy, op string) error {
	if err := checkProgramSetter(p, op, unix.EINVAL); err != nil {
		return err
	}
	switch strategy {
	case BPF_PROG_LOAD_STRATEGY_DISABLED, BPF_PROG_LOAD_STRATEGY_AUTO:
	case BPF_PROG_LOAD_STRATEGY_MANUAL:
		if p.obj != nil && progIsSubprog(p.obj, p) {
			return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': a subprogram cannot be loaded manually", p.name)}
		}
	default:
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': unknown load strategy %d", p.name, strategy)}
	}
	p.loadStrategy = strategy
	return nil
}

// BpfProgramSetType changes the program type before BpfObjectLoad. A
// different type drops the SEC table entry the open matched, so the load no
// longer prepares the program the way the section does (no kernel BTF
// attach target is looked up from the section name, a USDT program keeps
// its expected attach type and a tracing multi program gets no module), and
// BpfProgramAttach returns EOPNOTSUPP. The section name, the expected attach
// type and the flags stay, and so does a target BpfProgramSetAttachTarget
// set. Setting the type the program already has changes nothing. A program
// whose section has no entry, which opens as BPF_PROG_TYPE_UNSPEC, loads
// with the type it is given here.
//
// It returns EINVAL for a nil program and for a program whose object is
// closed, and EBUSY once BpfObjectLoad was called on the object, whether the
// load succeeded or not.
func BpfProgramSetType(p *BpfProgram, progType BpfProgType) error {
	if err := checkProgramSetter(p, "bpf_program__set_type", unix.EBUSY); err != nil {
		return err
	}
	if p.progType == progType {
		return nil
	}
	p.progType = progType
	p.secDef = nil
	return nil
}

// BpfProgramSetExpectedAttachType sets the expected attach type the program
// is loaded with, before BpfObjectLoad. It returns EINVAL for a nil program
// and for a program whose object is closed, and EBUSY once BpfObjectLoad was
// called on the object.
func BpfProgramSetExpectedAttachType(p *BpfProgram, attachType BpfAttachType) error {
	if err := checkProgramSetter(p, "bpf_program__set_expected_attach_type", unix.EBUSY); err != nil {
		return err
	}
	p.expectedAttachType = attachType
	return nil
}

// BpfProgramFlags returns the BPF_PROG_LOAD flags the program is loaded
// with, such as BPF_F_SLEEPABLE from a sleepable section. A nil program
// returns 0.
func BpfProgramFlags(p *BpfProgram) uint32 {
	if p == nil {
		return 0
	}
	return p.progFlags
}

// BpfProgramSetFlags replaces the program's BPF_PROG_LOAD flags before
// BpfObjectLoad. It returns EINVAL for a nil program and for a program whose
// object is closed, and EBUSY once BpfObjectLoad was called on the object.
func BpfProgramSetFlags(p *BpfProgram, flags uint32) error {
	if err := checkProgramSetter(p, "bpf_program__set_flags", unix.EBUSY); err != nil {
		return err
	}
	p.progFlags = flags
	return nil
}

// BpfProgramAddFlags sets flags in the program's BPF_PROG_LOAD flags, with
// the errors of BpfProgramSetFlags.
func BpfProgramAddFlags(p *BpfProgram, flags uint32) error {
	return BpfProgramSetFlags(p, BpfProgramFlags(p)|flags)
}

// BpfProgramClearFlags clears flags from the program's BPF_PROG_LOAD flags,
// with the errors of BpfProgramSetFlags.
func BpfProgramClearFlags(p *BpfProgram, flags uint32) error {
	return BpfProgramSetFlags(p, BpfProgramFlags(p)&^flags)
}

// checkProgramSetter returns the error of the setter op on p: EINVAL for a
// nil program and for a program whose object is closed, and busy once
// BpfObjectLoad was called on its object. libbpf's load strategy setters
// return EINVAL there and its other setters EBUSY.
func checkProgramSetter(p *BpfProgram, op string, busy unix.Errno) error {
	if p == nil {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	if p.obj == nil {
		return nil
	}
	if p.obj.closed {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': object is closed", p.name)}
	}
	if p.obj.attempted {
		return &Error{Op: op, Errno: busy, Log: fmt.Sprintf("prog '%s': object is already loaded", p.name)}
	}
	return nil
}

// BpfProgramInsnCnt returns the number of 8-byte BPF instructions that
// BpfProgramInsns returns: the program's own function before BpfObjectLoad,
// and after a successful load the final code, which includes the appended
// subprograms. A subprogram's count stays its own function's.
func BpfProgramInsnCnt(p *BpfProgram) int {
	if p == nil {
		return 0
	}
	return len(p.insns) / 8
}

// BpfProgramInsns returns the program's instruction bytes. Before
// BpfObjectLoad they are the program's own function as the object file holds
// it. A successful load replaces them with a copy of the final code the
// kernel received, or that BpfProgramLoad sends for a MANUAL program:
// CO-RE relocated, with a copy of every .text subprogram the program
// reaches appended in the order the load first reaches each, the calls
// pointing at those copies, and the map descriptors, global variable
// offsets and extern values patched in. A subprogram, which the program
// iteration skips, gets its own function after CO-RE instead, with every
// load of a subprogram address marked BPF_PSEUDO_FUNC, as libbpf leaves it:
// its calls, map loads and extern references stay as the object file has
// them, because they are relocated only in each copy appended to a main
// program. A DISABLED program gets its own function with those marks and
// without CO-RE, which the load skips for it. A failed load leaves every
// program as it was. The object file's section data is never changed.
//
// The slice belongs to the program. Do not modify it and do not use it
// after BpfObjectClose.
func BpfProgramInsns(p *BpfProgram) []byte {
	if p == nil {
		return nil
	}
	return p.insns
}

// BpfProgramFD returns the loaded program descriptor, or -1 before
// BpfObjectLoad and after BpfObjectClose. A subprogram is never loaded on its
// own, so it always returns -1, and so does a DISABLED program; a MANUAL
// program has -1 until BpfProgramLoad loads it.
func BpfProgramFD(p *BpfProgram) int {
	if p == nil {
		return -1
	}
	return p.fd
}
