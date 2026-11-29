// SPDX-License-Identifier: LGPL-2.1-only
// libbpf-source: src/libbpf.c
// libbpf-source: src/bpf.c
// libbpf-commit: 4f05fb027a08a8a66d03916cf6a68a91e2c720ea
// libbpf-symbols: bpf_program__clone, bpf_prog_load

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"encoding/binary"
	"fmt"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// BpfProgramCloneOpts are the load settings of BpfProgramClone. A nonzero
// field replaces the default the program or its object gives, and zero
// keeps the default; the log fields have no default and come only from
// here. The zero value, like nil options, loads the program with every
// default.
type BpfProgramCloneOpts struct {
	// AttachProgFD is the BPF program whose function AttachBtfID names,
	// for a freplace program or a tracing program attached to another
	// program. The default is the descriptor BpfProgramSetAttachTarget
	// gave the program. It cannot go with AttachBtfObjFD.
	AttachProgFD int

	// ProgFlags are the BPF_F_* load flags, such as BPF_F_SLEEPABLE, in
	// place of the program's, which its section and BpfProgramSetFlags
	// give.
	ProgFlags uint32

	// ProgIfindex is the network interface the program is offloaded or
	// bound to. A program has none by default. A program loaded with one
	// does not get the object's arena.
	ProgIfindex uint32

	// KernVersion is the kernel version code the load sends in place of
	// the object's, which only kernels before 5.0 read.
	KernVersion uint32

	// ExpectedAttachType, AttachBtfID and AttachBtfObjFD replace the
	// program's expected attach type, attach target BTF id and attach
	// target BTF object after the program's section prepared the load, as
	// BpfProgramClone describes, so they win over what that step found.
	ExpectedAttachType BpfAttachType
	AttachBtfID        uint32
	AttachBtfObjFD     int

	// FdArray is the array of map and BTF descriptors the program's
	// instructions name by index, in place of the object's, and
	// FdArrayCnt how many of its first descriptors the kernel binds to the
	// program as maps, which only kernels with fd_array_cnt read. The
	// count may come without an array; it then applies to the object's.
	// An empty FdArray counts as none. When neither is set, the program
	// gets the object's array with its arena bound, as BpfObjectLoad
	// loads it.
	FdArray    []int
	FdArrayCnt uint32

	// LogLevel is the verifier log level and LogBuf the buffer the kernel
	// writes the first LogSize bytes of. LogBuf and LogSize go together:
	// one without the other is EINVAL. At level 0 the load asks for no
	// log; when it fails and there is a buffer, it is tried again at level
	// 1 to write the log there. A nonzero level writes the log from the
	// first attempt on, and a log that does not fit fails the load with
	// the kernel's ENOSPC. The program's and the object's log settings are
	// never used. The slice is not kept after the call.
	LogLevel uint32
	LogBuf   []byte
	LogSize  uint32
}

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
// program, attach BTF object, BTF id and expected attach type, each
// replaced by a nonzero field of opts, which may be nil;
// BpfProgramCloneOpts describes the fields. On a kernel with fd_array_cnt
// the object's arena is bound to the clone through the object's fd array,
// unless opts gives an fd array, a count or an interface. The clone binds
// no .rodata map and neither fixes up nor keeps the verifier log.
//
// BpfObjectLoad releases the kernel BTFs of an object without a MANUAL
// program, so a later clone of a program whose instructions or attach
// target name a module BTF sends descriptor numbers that are closed, and
// the kernel refuses them, as in libbpf.
//
// It returns EINVAL for a nil program and a program whose object is
// closed, is not prepared or failed its prepare or load; then, after the
// section's step, whose error carries the bpf_program__clone op, for a log
// buffer without a size or a size without a buffer, a LogSize past the end
// of LogBuf, and an fd array shorter than FdArrayCnt or than the slots the
// program's kernel function calls name, which the kernel would read past.
// The load returns EINVAL with the bpf_prog_load op for a program without
// instructions and for both an attach program and an attach BTF object,
// from the program or from opts, and a load the kernel refuses returns its
// errno with the bpf_prog_load op and the log the kernel wrote into
// LogBuf, if any.
func BpfProgramClone(p *BpfProgram, opts *BpfProgramCloneOpts) (int, error) {
	const op = "bpf_program__clone"

	if err := checkClone(p); err != nil {
		return -1, err
	}
	if opts == nil {
		opts = &BpfProgramCloneOpts{}
	}
	if err := prepareProgLoad(p); err != nil {
		return -1, &Error{Op: op, Errno: errnoFromError(err), Log: err.Error()}
	}
	if err := checkCloneLog(p, opts); err != nil {
		return -1, err
	}

	code := cloneCode(p)
	attr, fdArray := cloneLoadAttr(p.obj, code, opts)
	if err := checkCloneFdArray(p, attr, code, fdArray); err != nil {
		return -1, err
	}
	logBuf := opts.LogBuf[:opts.LogSize]
	fd, err := cloneProgLoad(attr, code, append([]byte(p.obj.license), 0), logBuf, fdArray)
	if err != nil {
		return -1, &Error{Op: "bpf_prog_load", Errno: errnoFromError(err), Log: p.name + ": " + verifierLogString(logBuf)}
	}
	return fd, nil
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
func checkCloneLog(p *BpfProgram, opts *BpfProgramCloneOpts) error {
	const op = "bpf_program__clone"

	if (opts.LogBuf == nil) != (opts.LogSize == 0) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': log buffer and size must go together", p.name)}
	}
	if uint64(opts.LogSize) > uint64(len(opts.LogBuf)) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': log size %d is past the end of the buffer", p.name, opts.LogSize)}
	}
	return nil
}

// checkCloneFdArray returns EINVAL for a clone of p whose fd array, as
// fdArray holds it, is shorter than the count attr sends or than the
// highest slot a kernel function call in code names. The kernel reads that
// many descriptors from the array, past the end of a shorter slice.
func checkCloneFdArray(p *BpfProgram, attr *sys.ProgLoadAttr, code *progCode, fdArray []byte) error {
	const op = "bpf_program__clone"

	n := len(fdArray) / 4
	if uint64(attr.FdArrayCnt) > uint64(n) {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': fd_array_cnt %d is past the end of the %d-descriptor array", p.name, attr.FdArrayCnt, n)}
	}
	if slot := maxKfuncSlot(code.insns); slot > 0 && slot >= n {
		return &Error{Op: op, Errno: unix.EINVAL, Log: fmt.Sprintf("prog '%s': a kfunc call names fd array slot %d, past the end of the %d-descriptor array", p.name, slot, n)}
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
// a count or an interface, the log level from opts, and every nonzero
// field of opts in place of its default. The records it drops are dropped
// from code too.
func cloneLoadAttr(obj *BpfObject, code *progCode, opts *BpfProgramCloneOpts) (*sys.ProgLoadAttr, []byte) {
	attr := progLoadAttr(obj, code, opts.LogLevel)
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
	if !featBtfFunc.supported() || obj.btfFD <= 0 {
		dropProgBTF(attr, code)
	}
	if opts.ExpectedAttachType != 0 {
		attr.ExpectedAttachType = uint32(opts.ExpectedAttachType)
	}
	if opts.AttachBtfID != 0 {
		attr.AttachBtfID = opts.AttachBtfID
	}
	if opts.AttachBtfObjFD != 0 {
		attr.AttachBtfObjFD = int32(opts.AttachBtfObjFD)
	}

	attr.FdArrayCnt = opts.FdArrayCnt
	if len(opts.FdArray) != 0 {
		return attr, fdsBytes(opts.FdArray)
	}
	if opts.FdArrayCnt == 0 {
		bindArena(obj, attr, featFdArrayCnt.supported)
	}
	return attr, fdArrayBytes(obj)
}

// dropProgBTF clears the object BTF and the function and line records from
// attr and code, for a kernel that takes no BTF function info.
func dropProgBTF(attr *sys.ProgLoadAttr, code *progCode) {
	attr.ProgBtfFD = 0
	attr.FuncInfoRecSize, attr.FuncInfoCnt = 0, 0
	attr.LineInfoRecSize, attr.LineInfoCnt = 0, 0
	code.funcInfo, code.lineInfo = nil, nil
}

// fdsBytes returns fds as the native-endian 32-bit descriptors of an fd
// array.
func fdsBytes(fds []int) []byte {
	buf := make([]byte, 0, 4*len(fds))
	for _, fd := range fds {
		buf = binary.NativeEndian.AppendUint32(buf, uint32(fd))
	}
	return buf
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
