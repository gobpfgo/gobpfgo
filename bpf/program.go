// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf

import "github.com/gobpfgo/gobpfgo/libbpf"

// Program is one program of an Object.
//
// A Program keeps its Object but owns nothing: the Object owns the core
// program and its descriptor. After the Object is closed, every Program
// method with an error result returns ErrClosed and the accessors return a
// zero value, -1 for FD. A Link returned by an attach method is independent of
// the Program and the Object.
type Program struct {
	prog *libbpf.BpfProgram
	obj  *Object
}

// live returns the core program, or nil for a nil Program or a closed
// Object. The core accessors return their zero value for nil.
func (p *Program) live() *libbpf.BpfProgram {
	if p == nil || p.obj.closed {
		return nil
	}
	return p.prog
}

// isClosed reports whether the Program's Object is closed. A nil Program is
// not closed; its methods pass nil to the core, which rejects it.
func (p *Program) isClosed() bool {
	return p != nil && p.obj.closed
}

// Name returns the program's function name.
func (p *Program) Name() string {
	return libbpf.BpfProgramName(p.live())
}

// Type returns the program type the section name selects.
func (p *Program) Type() libbpf.BpfProgType {
	return libbpf.BpfProgramTypeOf(p.live())
}

// SetType changes the program type before Load. A different type drops
// what the section name selected: Load no longer prepares the program for
// its section and Attach returns EOPNOTSUPP, while the section name, the
// expected attach type and the flags stay. A program whose section selects
// no type, which opens as BPF_PROG_TYPE_UNSPEC, loads with the type set
// here. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise: EBUSY once Load was called, even a failed one,
// or a Prepare failed. See libbpf.BpfProgramSetType.
func (p *Program) SetType(progType libbpf.BpfProgType) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetType(p.live(), progType)
}

// ExpectedAttachType returns the expected attach type the section name
// selects, or BPF_ATTACH_TYPE_UNSPEC when the section needs none.
func (p *Program) ExpectedAttachType() libbpf.BpfAttachType {
	return libbpf.BpfProgramExpectedAttachType(p.live())
}

// SetExpectedAttachType sets the expected attach type the program is
// loaded with, before Load; a Prepare before does not stop it. It returns
// ErrClosed after the Object is closed and the core *libbpf.Error
// otherwise: EBUSY once Load was called, even a failed one, or a Prepare
// failed. See libbpf.BpfProgramSetExpectedAttachType.
func (p *Program) SetExpectedAttachType(attachType libbpf.BpfAttachType) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetExpectedAttachType(p.live(), attachType)
}

// Flags returns the BPF_PROG_LOAD flags the program is loaded with, such
// as BPF_F_SLEEPABLE from a sleepable section.
func (p *Program) Flags() uint32 {
	return libbpf.BpfProgramFlags(p.live())
}

// SetFlags replaces the program's BPF_PROG_LOAD flags before Load; a
// Prepare before does not stop it. It returns ErrClosed after the Object
// is closed and the core *libbpf.Error otherwise: EBUSY once Load was
// called, even a failed one, or a Prepare failed. See
// libbpf.BpfProgramSetFlags.
func (p *Program) SetFlags(flags uint32) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetFlags(p.live(), flags)
}

// AddFlags sets flags in the program's BPF_PROG_LOAD flags, with the
// errors of SetFlags. See libbpf.BpfProgramAddFlags.
func (p *Program) AddFlags(flags uint32) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramAddFlags(p.live(), flags)
}

// ClearFlags clears flags from the program's BPF_PROG_LOAD flags, with the
// errors of SetFlags. See libbpf.BpfProgramClearFlags.
func (p *Program) ClearFlags(flags uint32) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramClearFlags(p.live(), flags)
}

// SectionName returns the ELF section name, such as "kprobe/do_sys_openat2".
func (p *Program) SectionName() string {
	return libbpf.BpfProgramSectionName(p.live())
}

// InsnCnt returns the number of 8-byte instructions Insns returns.
func (p *Program) InsnCnt() int {
	return libbpf.BpfProgramInsnCnt(p.live())
}

// Insns returns the program's instruction bytes: its own function before
// Load, and the final code the kernel received after a successful Load. The
// slice belongs to the Object; do not modify it or use it after Close.
func (p *Program) Insns() []byte {
	return libbpf.BpfProgramInsns(p.live())
}

// SetInsns replaces the program's instructions with a copy of insns, a
// whole number of 8-byte BPF instructions, before Load. Before Prepare the
// copy is what the prepare relocates, so the relocations of the program's
// own function must still fit it; after Prepare it replaces the final code,
// which Object.Load, or Program.Load for a MANUAL program, sends as it is.
// This is an advanced call: the caller must know what the instructions
// need. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise: EINVAL for a length that is not a multiple of 8,
// and EBUSY once Load was called, even a failed one, or a Prepare failed.
// See libbpf.BpfProgramSetInsns.
func (p *Program) SetInsns(insns []byte) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetInsns(p.live(), insns)
}

// FD returns the loaded program descriptor, or -1 before Load and after the
// Object is closed. The descriptor belongs to the Object.
func (p *Program) FD() int {
	return libbpf.BpfProgramFD(p.live())
}

// Load loads a MANUAL program, one in a section that starts with '!' or
// set with SetLoadStrategy, once Object.Prepare or Object.Load prepared its
// Object: after Object.Prepare it works before or after Object.Load, which
// skips such a program. The descriptor belongs to the Object, as for
// Object.Load, and a load the kernel refuses leaves FD -1 and can be tried
// again. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise: EINVAL for an Object that is not prepared or
// failed its prepare or load and for a program that is not MANUAL, EBUSY
// for a program that is already loaded, and the kernel's errno with the
// verifier log for a refused load. See libbpf.BpfProgramLoad.
func (p *Program) Load() error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramLoad(p.live())
}

// Clone loads a new kernel instance of the program, from its final
// instructions, and returns its descriptor. The caller owns the descriptor
// and must close it with unix.Close: the Object does not track it, and the
// instance stays loaded after Close until the caller closes it. The
// Program keeps its own FD, and each call loads another instance, for any
// load strategy. opts may be nil; each nonzero field replaces the setting
// the program has, and the log comes only from opts. It returns -1 and
// ErrClosed after the Object is closed, and -1 and the core *libbpf.Error
// otherwise: EINVAL before Object.Prepare or Object.Load and after a failed
// prepare or load, and the kernel's errno for a refused load. See
// libbpf.BpfProgramClone.
func (p *Program) Clone(opts *libbpf.BpfProgLoadOpts) (int, error) {
	if p.isClosed() {
		return -1, ErrClosed
	}
	return libbpf.BpfProgramClone(p.live(), opts)
}

// Autoload reports whether Object.Load loads the program, which is the
// case for the AUTO load strategy. A program in a section that starts with
// '?' or '!' reports false. See libbpf.BpfProgramAutoload.
func (p *Program) Autoload() bool {
	return libbpf.BpfProgramAutoload(p.live())
}

// SetAutoload sets the AUTO load strategy when autoload is true, so
// Object.Load loads the program, and the DISABLED one when it is false, so
// it is skipped; a MANUAL program is MANUAL no more. It returns ErrClosed
// after the Object is closed and the core *libbpf.Error otherwise, with the
// errors of SetLoadStrategy. See libbpf.BpfProgramSetAutoload.
func (p *Program) SetAutoload(autoload bool) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetAutoload(p.live(), autoload)
}

// LoadStrategy returns the program's load strategy: AUTO for a program
// Object.Load loads, MANUAL for one Program.Load loads, and DISABLED for
// one neither loads. See libbpf.BpfProgramLoadStrategy.
func (p *Program) LoadStrategy() libbpf.BpfProgLoadStrategy {
	return libbpf.BpfProgramLoadStrategy(p.live())
}

// SetLoadStrategy sets whether and how the program is loaded, before
// Prepare or Load: a DISABLED program is skipped, an AUTO one is loaded by
// Object.Load and a MANUAL one is prepared with the Object and loaded by
// Program.Load. It returns ErrClosed after the Object is closed and the
// core *libbpf.Error otherwise: EINVAL once Prepare or Load was called,
// even a failed one, for an unknown strategy and for MANUAL on a
// subprogram. See libbpf.BpfProgramSetLoadStrategy.
func (p *Program) SetLoadStrategy(strategy libbpf.BpfProgLoadStrategy) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetLoadStrategy(p.live(), strategy)
}

// Autoattach reports whether the program is marked to be attached
// automatically, which every program is from the open on until
// SetAutoattach turns it off. Nothing in the layer or the core reads the
// mark. See libbpf.BpfProgramAutoattach.
func (p *Program) Autoattach() bool {
	return libbpf.BpfProgramAutoattach(p.live())
}

// SetAutoattach marks or unmarks the program to be attached automatically,
// at any time; nothing reads the mark, as Autoattach describes. It is a
// no-op after the Object is closed. See libbpf.BpfProgramSetAutoattach.
func (p *Program) SetAutoattach(autoattach bool) {
	libbpf.BpfProgramSetAutoattach(p.live(), autoattach)
}

// LogLevel returns the verifier log level the program is loaded with: the
// KernelLogLevel of the open options, or what SetLogLevel set. See
// libbpf.BpfProgramLogLevel.
func (p *Program) LogLevel() uint32 {
	return libbpf.BpfProgramLogLevel(p.live())
}

// SetLogLevel sets the verifier log level the program is loaded with. At
// level 0 a failed load is tried again at level 1, so its error carries the
// log; a nonzero level logs every load, also a successful one. The log goes
// to the buffer of SetLogBuf, or the open options' KernelLogBuf, or one of
// the load's own. It returns ErrClosed after the Object is closed and the
// core *libbpf.Error otherwise: EBUSY once Load was called, even a failed
// one, or a Prepare failed, unless the program is MANUAL. See
// libbpf.BpfProgramSetLogLevel.
func (p *Program) SetLogLevel(logLevel uint32) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetLogLevel(p.live(), logLevel)
}

// LogBuf returns the buffer SetLogBuf gave the program and the size of it
// the kernel may write, or nil and 0 when the program has none and its log
// goes to the Object's buffer. See libbpf.BpfProgramLogBuf.
func (p *Program) LogBuf() ([]byte, uintptr) {
	return libbpf.BpfProgramLogBuf(p.live())
}

// SetLogBuf gives the program its own buffer for the verifier log of its
// loads, in place of the open options' KernelLogBuf: the kernel writes the
// first logSize bytes of logBuf, each load overwriting the last. A nil
// logBuf with logSize 0 gives the log back to the Object's buffer. The
// slice is kept, not copied. It returns ErrClosed after the Object is
// closed and the core *libbpf.Error otherwise: EINVAL when only one of
// logBuf and logSize is set or logSize is past the end of logBuf, and the
// EBUSY of SetLogLevel. See libbpf.BpfProgramSetLogBuf.
func (p *Program) SetLogBuf(logBuf []byte, logSize uintptr) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetLogBuf(p.live(), logBuf, logSize)
}

// Info returns the kernel metadata of the loaded program, including the line
// info libbpf.BpfProgLineInfoNew takes. It returns ErrClosed after the Object
// is closed and the core *libbpf.Error otherwise, with EINVAL before Load.
// See libbpf.BpfProgramInfo.
func (p *Program) Info() (*libbpf.BpfProgInfo, error) {
	if p.isClosed() {
		return nil, ErrClosed
	}
	return libbpf.BpfProgramInfo(p.live())
}

// BindMap makes the loaded program hold a reference to m, as if its code
// used it: the kernel lists m among the program's maps and keeps m as long
// as the program lives, also after m's Object is closed. Binding a map the
// program already holds changes nothing. m may belong to another Object,
// since the kernel binds any loaded map to any loaded program. To bind a
// map to a descriptor from Clone, call libbpf.BpfProgBindMap with it and
// m.FD().
//
// It returns ErrClosed when the program's or m's Object is closed and the
// core *libbpf.Error otherwise. A nil Program or Map, or one without a
// descriptor, goes to the core as -1, which the kernel refuses with EBADF,
// and a map the Load did not create, which holds a placeholder, is the
// kernel's EINVAL. See libbpf.BpfProgBindMap.
func (p *Program) BindMap(m *Map) error {
	if p.isClosed() || m.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgBindMap(p.FD(), m.FD())
}

// SetAttachTarget sets what the program is loaded against, before Load: the
// function attachFuncName of the loaded program attachProgFD, such as the
// function a freplace program replaces, or of the kernel when attachProgFD
// is 0. With attachFuncName empty, the section target is looked up in the
// program attachProgFD at Load. The caller keeps attachProgFD open until
// Load. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise. See libbpf.BpfProgramSetAttachTarget.
func (p *Program) SetAttachTarget(attachProgFD int, attachFuncName string) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramSetAttachTarget(p.live(), attachProgFD, attachFuncName)
}

// Pin pins the loaded program at path on bpffs, creating a missing parent
// directory. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise.
func (p *Program) Pin(path string) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramPin(p.live(), path)
}

// Unpin removes the program's pin at path. The program descriptor stays
// open. It returns ErrClosed after the Object is closed and the core
// *libbpf.Error otherwise.
func (p *Program) Unpin(path string) error {
	if p.isClosed() {
		return ErrClosed
	}
	return libbpf.BpfProgramUnpin(p.live(), path)
}
