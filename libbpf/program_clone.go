// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__clone, bpf_prog_load

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"cmp"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// BpfProgramCloneOpts is the options type of BpfProgramClone, the load
// settings BpfProgLoadOpts describes.
type BpfProgramCloneOpts = BpfProgLoadOpts

// BpfProgramClone loads a new instance of the program of an object that
// BpfObjectPrepare or BpfObjectLoad prepared and returns its descriptor,
// which the caller owns and must close with unix.Close; BpfObjectClose
// does not close it, and it stays loaded after the close. The program
// keeps its own descriptor, -1 before a load, and can be cloned again: each
// call loads another kernel program. The object's load state does not
// change, and the clone works for every program, whatever its load
// strategy and whether BpfObjectLoad or BpfProgramLoad loaded it or not.
//
// The clone sends the program's final instructions, which BpfProgramInsns
// returns, with the function and line records the prepare made for it: the
// code the object load sends, or what BpfProgramSetInsns set since. A
// DISABLED program, which the prepare does not relocate, sends its own
// instructions without records. The program's section first prepares the
// load as BpfObjectLoad does, which may resolve and keep the program's
// attach target or expected attach type. The load gets the program's type,
// name and flags, the object's license, kernel version and BTF, sent with
// the records on a kernel with BTF function info, and the program's attach
// program, attach BTF object, BTF id and expected attach type. opts may be
// nil; each nonzero field of it replaces its default: AttachProgFD the
// attach program BpfProgramSetAttachTarget gave the program, ProgFlags the
// program's flags, KernVersion the object's kernel version, and
// ExpectedAttachType, AttachBtfID and AttachBtfObjFD what the program has
// once its section prepared the load, so they win over what that step
// found, and TokenFD the object's BPF token; the load sends a token with
// BPF_F_TOKEN_FD added to its flags. A program has no interface by default,
// so ProgIfindex has no default to replace.
//
// FdArray replaces the object's fd array and FdArrayCnt is sent as it is;
// the count may come without an array, and then applies to the object's.
// When opts gives neither, nor an interface, the object's arena is bound to
// the clone through the object's fd array on a kernel with fd_array_cnt,
// as BpfObjectLoad binds it. The log comes only from opts, never from the
// program or the object: at LogLevel 0 the load asks for no log, and when
// it fails and LogBuf is set it is tried again at level 1 to write the log
// there; a nonzero level writes the log from the first attempt on, and a
// log that does not fit fails the load with the kernel's ENOSPC. The log
// buffer is not kept after the call. The clone neither fixes up nor keeps
// the verifier log, and it binds no map beyond those its code uses, not
// even the object's .rodata maps, which BpfObjectLoad binds to each program
// it loads; bind those the caller needs to the returned descriptor with
// BpfProgBindMap.
//
// A program a custom section handler matched has no section step; when the
// handler has a ProgPrepareLoadFn, it runs on the clone's settings, as
// LibbpfProgPrepareLoadFn describes, before the caller's ExpectedAttachType,
// AttachBtfID and AttachBtfObjFD are applied again.
//
// BpfObjectLoad releases the kernel BTFs of an object without a MANUAL
// program, so a later clone of a program whose instructions or attach
// target name a module BTF sends descriptor numbers that are closed, and
// the kernel refuses them, as in libbpf.
//
// It returns EINVAL for a nil program and a program whose object is
// closed, is not prepared or failed its prepare or load; then the error of
// the section's step or of the handler's ProgPrepareLoadFn, with the
// bpf_program__clone op; then EINVAL for a log buffer without a size or a
// size without a buffer, a LogSize past the end of LogBuf, and an fd array
// shorter than FdArrayCnt or than the slots the program's kernel function
// calls name, which the kernel would read past. The load returns EINVAL
// with the bpf_prog_load op for a program without instructions and for
// both an attach program and an attach BTF object, from the program or
// from opts, and a load the kernel refuses returns its errno with the
// bpf_prog_load op and the log the kernel wrote into LogBuf, if any.
func BpfProgramClone(p *BpfProgram, opts *BpfProgLoadOpts) (int, error) {
	const op = "bpf_program__clone"

	if err := checkClone(p); err != nil {
		return -1, err
	}
	if opts == nil {
		opts = &BpfProgLoadOpts{}
	}
	if err := prepareProgLoad(p); err != nil {
		return -1, &Error{Op: op, Errno: errnoFromError(err), Log: err.Error()}
	}

	code := cloneCode(p)
	attr, fdArray := cloneLoadAttr(p.obj, code, opts)
	log := cloneLog{level: opts.LogLevel, buf: opts.LogBuf, size: opts.LogSize}
	if h := progHandlerOf(p); h != nil && h.opts.ProgPrepareLoadFn != nil {
		var err error
		if fdArray, log, err = clonePrepareLoad(p, h, code, attr, fdArray, log); err != nil {
			return -1, err
		}
	}
	applyCloneOverrides(attr, opts)
	if err := checkCloneLog(p, log); err != nil {
		return -1, err
	}
	if err := checkLoadFdArray(op, p, attr, code, fdArray); err != nil {
		return -1, err
	}

	attr.LogLevel = log.level
	logBuf := log.buf[:log.size]
	fd, err := cloneProgLoad(attr, code, append([]byte(p.obj.license), 0), logBuf, fdArray)
	if err != nil {
		return -1, &Error{Op: "bpf_prog_load", Errno: errnoFromError(err), Log: p.name + ": " + verifierLogString(logBuf)}
	}
	return fd, nil
}

// cloneLog is the verifier log level, buffer and size of a clone.
type cloneLog struct {
	level uint32
	buf   []byte
	size  uint32
}

// clonePrepareLoad runs the ProgPrepareLoadFn of p's custom handler h on
// the settings of a clone: attr, the fd array fdArray and log. It returns
// the fd array and log the callback left, with attr holding the rest, and
// code and attr the program's type and instructions as the callback left
// them, as libbpf reads them after it; a failed callback returns its
// error with the bpf_program__clone op and, as libbpf prints nothing, no
// message of the port's own.
func clonePrepareLoad(p *BpfProgram, h *progHandler, code *progCode, attr *sys.ProgLoadAttr, fdArray []byte, log cloneLog) ([]byte, cloneLog, error) {
	opts := progLoadOptsOf(attr, fdArray, log.level, log.buf, log.size)
	if err := h.opts.ProgPrepareLoadFn(p, opts, h.opts.Cookie); err != nil {
		return nil, log, callbackError("bpf_program__clone", err)
	}
	fdArray = setProgLoadAttr(attr, opts)
	refreshProgLoadAttr(attr, code, p)
	return fdArray, cloneLog{level: opts.LogLevel, buf: opts.LogBuf, size: opts.LogSize}, nil
}

// checkClone returns EINVAL for a clone of p before anything is resolved
// or loaded: for a nil program and a program whose object is closed, is
// not prepared or failed its prepare or load.
func checkClone(p *BpfProgram) error {
	const op = "bpf_program__clone"

	if p == nil || p.obj == nil || p.obj.closed {
		return &Error{Op: op, Errno: unix.EINVAL}
	}
	obj := p.obj
	if obj.state < objPrepared {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': object '%s' is not prepared", p.name, obj.name)}
	}
	if obj.loadFailed {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': object '%s' failed to load", p.name, obj.name)}
	}
	return nil
}

// checkCloneLog returns EINVAL for a clone of p with a log buffer without
// a size or a size without a buffer, which the load refuses, and for a size
// past the end of the buffer, which the kernel would write past.
func checkCloneLog(p *BpfProgram, log cloneLog) error {
	const op = "bpf_program__clone"

	if (log.buf == nil) != (log.size == 0) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': log buffer and size must go together", p.name)}
	}
	if uint64(log.size) > uint64(len(log.buf)) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': log size %d is past the end of the buffer", p.name, log.size)}
	}
	return nil
}

// maxKfuncSlot returns the highest fd array slot a kernel function call in
// insns names in its offset, or 0 when none names one: slot 0 stands for
// vmlinux, whose functions need no array.
func maxKfuncSlot(insns []byte) int {
	slot := 0
	for off := 0; off+bpfInsnLength <= len(insns); off += bpfInsnLength {
		insn := decodeBpfInsn(insns[off:])
		if insn.Code == bpfJmpCall && insn.Src == bpfPseudoKfuncCall {
			slot = max(slot, int(insn.Off))
		}
	}
	return slot
}

// cloneCode returns the code a clone of p sends: the program's instructions
// with the function and line records the prepare made for it, if it
// relocated the program.
func cloneCode(p *BpfProgram) *progCode {
	code := &progCode{prog: p, insns: p.insns}
	if p.loadCode != nil {
		code.funcInfo = p.loadCode.funcInfo
		code.lineInfo = p.loadCode.lineInfo
	}
	return code
}

// cloneLoadAttr returns the BPF_PROG_LOAD attributes of a clone of code's
// program with opts, and the fd array to send: progLoadAttr's defaults,
// which read the program after its section prepared the load, the
// object's BTF and the records only on a kernel with BTF function info,
// the object's fd array with its arena bound unless opts gives an array,
// a count or an interface, the nonzero attach program, flags and kernel
// version of opts in place of their defaults, and the BPF token of opts, or
// else the object's, with BPF_F_TOKEN_FD. The records it drops
// are dropped from code too. The log and the expected attach type, attach
// BTF id and attach BTF object of opts are left to the caller, which
// applies the last three after a custom handler's ProgPrepareLoadFn with
// applyCloneOverrides.
func cloneLoadAttr(obj *BpfObject, code *progCode, opts *BpfProgLoadOpts) (*sys.ProgLoadAttr, []byte) {
	attr := progLoadAttr(obj, code, 0)
	if opts.AttachProgFD != 0 {
		attr.AttachProgFD = uint32(opts.AttachProgFD)
	}
	if opts.ProgFlags != 0 {
		attr.ProgFlags = opts.ProgFlags
	}
	attr.ProgIfindex = opts.ProgIfindex
	if opts.KernVersion != 0 {
		attr.KernVersion = opts.KernVersion
	}
	if !kernelSupports(obj, &featBtfFunc) || obj.btfFD <= 0 {
		dropProgBTF(attr, code)
	}

	attr.FdArrayCnt = opts.FdArrayCnt
	if len(opts.FdArray) == 0 && opts.FdArrayCnt == 0 {
		bindArena(obj, attr, featureFn(obj, &featFdArrayCnt))
	}
	setProgToken(attr, cmp.Or(opts.TokenFD, obj.tokenFD))
	if len(opts.FdArray) != 0 {
		return attr, fdsBytes(opts.FdArray)
	}
	return attr, fdArrayBytes(obj)
}

// applyCloneOverrides puts the nonzero expected attach type, attach BTF id
// and attach BTF object of opts into attr, over what the program, its
// section and a custom handler gave.
func applyCloneOverrides(attr *sys.ProgLoadAttr, opts *BpfProgLoadOpts) {
	if opts.ExpectedAttachType != 0 {
		attr.ExpectedAttachType = uint32(opts.ExpectedAttachType)
	}
	if opts.AttachBtfID != 0 {
		attr.AttachBtfID = opts.AttachBtfID
	}
	if opts.AttachBtfObjFD != 0 {
		attr.AttachBtfObjFD = int32(opts.AttachBtfObjFD)
	}
}

// dropProgBTF clears the object BTF and the function and line records from
// attr and code, for a kernel that takes no BTF function info.
func dropProgBTF(attr *sys.ProgLoadAttr, code *progCode) {
	attr.ProgBtfFD = 0
	attr.FuncInfoRecSize, attr.FuncInfoCnt = 0, 0
	attr.LineInfoRecSize, attr.LineInfoCnt = 0, 0
	code.funcInfo, code.lineInfo = nil, nil
}

// cloneProgLoad loads code with attr and returns the new descriptor. At
// log level 0 it sends no log buffer, and a failed load with logBuf is
// tried once more at level 1 to write the log there; at a nonzero level it
// sends logBuf from the first attempt on.
func cloneProgLoad(attr *sys.ProgLoadAttr, code *progCode, license, logBuf, fdArray []byte) (int, error) {
	if attr.LogLevel != 0 {
		return sys.ProgLoad(attr, code.insns, license, logBuf, code.funcInfo, code.lineInfo, fdArray)
	}
	fd, err := sys.ProgLoad(attr, code.insns, license, nil, code.funcInfo, code.lineInfo, fdArray)
	if err == nil || len(logBuf) == 0 {
		return fd, err
	}
	attr.LogLevel = 1
	return sys.ProgLoad(attr, code.insns, license, logBuf, code.funcInfo, code.lineInfo, fdArray)
}
