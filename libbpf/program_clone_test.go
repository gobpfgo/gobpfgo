// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gobpfgo/gobpfgo/internal/sys"
	"golang.org/x/sys/unix"
)

// TestBpfProgramCloneRefusals checks the refusals a clone returns before
// anything reaches the kernel, which leave the program without a
// descriptor and the object in its state: a nil program, an object that is
// not prepared, is closed or failed its load, a log buffer without a size
// or a size without a buffer, a log size past the end of the buffer, and
// an fd array shorter than its count or than the slot a kernel function
// call names. The object's state is set by hand, since the clone reads
// nothing else of the prepare before its options, and xdp_auto's section
// step makes no system call.
func TestBpfProgramCloneRefusals(t *testing.T) {
	logBuf := make([]byte, 16)
	for _, tc := range []struct {
		name   string
		state  objState
		failed bool
		closed bool
		insns  []byte
		opts   *BpfProgramCloneOpts
		log    string
	}{
		{name: "not prepared", state: objOpen, log: "is not prepared"},
		{name: "closed", state: objPrepared, closed: true},
		{name: "failed", state: objLoaded, failed: true, log: "failed to load"},
		{name: "size without buffer", state: objPrepared, opts: &BpfProgramCloneOpts{LogSize: 1}, log: "must go together"},
		{name: "buffer without size", state: objPrepared, opts: &BpfProgramCloneOpts{LogBuf: logBuf}, log: "must go together"},
		{name: "log size past buffer", state: objPrepared, opts: &BpfProgramCloneOpts{LogBuf: logBuf, LogSize: 17}, log: "past the end of the buffer"},
		{name: "count past array", state: objPrepared, opts: &BpfProgramCloneOpts{FdArray: []int{3}, FdArrayCnt: 2}, log: "fd_array_cnt 2"},
		{name: "count without array", state: objPrepared, opts: &BpfProgramCloneOpts{FdArrayCnt: 1}, log: "fd_array_cnt 1"},
		{name: "kfunc slot past array", state: objPrepared, insns: kfuncCallInsns(2), opts: &BpfProgramCloneOpts{FdArray: []int{0, 3}}, log: "slot 2"},
		{name: "kfunc slot without array", state: objPrepared, insns: kfuncCallInsns(1), log: "slot 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := openProg(t, loadStrategyObject)
			auto := findProgram(t, obj, "xdp_auto")
			obj.state, obj.loadFailed = tc.state, tc.failed
			if tc.insns != nil {
				auto.insns = tc.insns
			}
			if tc.closed {
				BpfObjectClose(obj)
			}

			fd, err := BpfProgramClone(auto, tc.opts)
			checkCloneRefusal(t, fd, err, tc.log)
			if obj.state != tc.state || BpfProgramFD(auto) != -1 {
				t.Errorf("state %d and descriptor %d after the clone, want %d and -1", obj.state, BpfProgramFD(auto), tc.state)
			}
		})
	}

	fd, err := BpfProgramClone(nil, nil)
	checkCloneRefusal(t, fd, err, "")
}

// kfuncCallInsns returns a call of a kernel function in fd array slot
// slot, followed by an exit.
func kfuncCallInsns(slot int16) []byte {
	insns := make([]byte, 2*bpfInsnLength)
	encodeBpfInsn(insns, bpfInsn{Code: bpfJmpCall, Src: bpfPseudoKfuncCall, Off: slot, Imm: 1})
	encodeBpfInsn(insns[bpfInsnLength:], bpfInsn{Code: bpfJMP | bpfExit})
	return insns
}

// TestMaxKfuncSlot checks that only kernel function calls name fd array
// slots: a vmlinux call names none, and the offsets of a helper call and a
// subprogram call do not count.
func TestMaxKfuncSlot(t *testing.T) {
	var insns []byte
	for _, insn := range []bpfInsn{
		{Code: bpfJmpCall, Src: bpfPseudoKfuncCall, Off: 0, Imm: 1},
		{Code: bpfJmpCall, Src: bpfPseudoKfuncCall, Off: 3, Imm: 2},
		{Code: bpfJmpCall, Src: 0, Off: 5, Imm: 14},
		{Code: bpfJmpCall, Src: 1, Off: 7, Imm: 1},
		{Code: bpfJMP | bpfExit},
	} {
		buf := make([]byte, bpfInsnLength)
		encodeBpfInsn(buf, insn)
		insns = append(insns, buf...)
	}
	if got := maxKfuncSlot(insns); got != 3 {
		t.Errorf("slot %d, want 3", got)
	}
	if got := maxKfuncSlot(insns[:bpfInsnLength]); got != 0 {
		t.Errorf("vmlinux call: slot %d, want 0", got)
	}
}

// checkCloneRefusal requires a clone to have returned -1 and EINVAL with
// the bpf_program__clone op and log in its message.
func checkCloneRefusal(t *testing.T, fd int, err error, log string) {
	t.Helper()

	var e *Error
	if fd != -1 || !errors.As(err, &e) || e.Op != "bpf_program__clone" || e.Errno != unix.EINVAL || !strings.Contains(e.Log, log) {
		t.Errorf("clone = %d, %v, want -1 and EINVAL from bpf_program__clone with %q", fd, err, log)
	}
}

// TestCloneLoadAttr checks the attributes of a clone: without options the
// program's type, flags, expected attach type and attach target, the
// object's kernel version and BTF with the program's records on a kernel
// with BTF function info, no log level and no fd array; with options every
// nonzero field in place of its default, the expected attach type, attach
// BTF id and attach BTF object only once applyCloneOverrides applies them,
// and the caller's fd array with its count, or the count alone with the
// object's array. The log level is left to BpfProgramClone.
func TestCloneLoadAttr(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	auto := findProgram(t, obj, "xdp_auto")
	auto.attachProgFD, auto.attachBTFID = 9, 5
	auto.loadCode = &progCode{prog: auto, funcInfo: make([]byte, 8), lineInfo: make([]byte, 16)}
	obj.btfFD = 77
	t.Cleanup(func() { obj.btfFD = -1 })

	attr, fdArray := cloneLoadAttr(obj, cloneCode(auto), &BpfProgramCloneOpts{})
	want := sys.ProgLoadAttr{
		ProgType:           uint32(BPF_PROG_TYPE_XDP),
		InsnCnt:            uint32(BpfProgramInsnCnt(auto)),
		KernVersion:        obj.kernVersion,
		ProgFlags:          BpfProgramFlags(auto),
		ExpectedAttachType: uint32(BPF_XDP),
		AttachProgFD:       9,
		AttachBtfID:        5,
	}
	want.SetProgName("xdp_auto")
	if featBtfFunc.supported() {
		want.ProgBtfFD = 77
		want.FuncInfoRecSize, want.FuncInfoCnt = 8, 1
		want.LineInfoRecSize, want.LineInfoCnt = 16, 1
	}
	if *attr != want || fdArray != nil {
		t.Errorf("defaults:\n got %+v, fd array %x\nwant %+v, none", *attr, fdArray, want)
	}

	opts := &BpfProgramCloneOpts{
		AttachProgFD:       11,
		ProgFlags:          BPF_F_SLEEPABLE,
		ProgIfindex:        3,
		KernVersion:        0x50a00,
		ExpectedAttachType: BPF_XDP_DEVMAP,
		AttachBtfID:        12,
		AttachBtfObjFD:     13,
		FdArray:            []int{0, 21},
		FdArrayCnt:         2,
		LogLevel:           2,
	}
	attr, fdArray = cloneLoadAttr(obj, cloneCode(auto), opts)
	want.AttachProgFD, want.ProgFlags, want.ProgIfindex, want.KernVersion = 11, BPF_F_SLEEPABLE, 3, 0x50a00
	want.FdArrayCnt = 2
	if *attr != want || !bytes.Equal(fdArray, fdsBytes([]int{0, 21})) {
		t.Errorf("overrides before the handler step:\n got %+v, fd array %x\nwant %+v, %x", *attr, fdArray, want, fdsBytes([]int{0, 21}))
	}
	applyCloneOverrides(attr, opts)
	want.ExpectedAttachType, want.AttachBtfID, want.AttachBtfObjFD = uint32(BPF_XDP_DEVMAP), 12, 13
	if *attr != want {
		t.Errorf("overrides:\n got %+v\nwant %+v", *attr, want)
	}

	obj.fdArray = []int32{0, 31}
	attr, fdArray = cloneLoadAttr(obj, cloneCode(auto), &BpfProgramCloneOpts{FdArrayCnt: 1})
	if attr.FdArrayCnt != 1 || !bytes.Equal(fdArray, fdArrayBytes(obj)) {
		t.Errorf("count alone: count %d, fd array %x, want 1 and the object's %x", attr.FdArrayCnt, fdArray, fdArrayBytes(obj))
	}
}

// TestCloneCode checks the code a clone sends: the program's instructions,
// with the records of its load code when the prepare relocated it and
// none for a DISABLED program, which has no load code.
func TestCloneCode(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	auto, disabled := findProgram(t, obj, "xdp_auto"), findProgram(t, obj, "xdp_disabled")
	auto.loadCode = &progCode{prog: auto, insns: []byte{1}, funcInfo: []byte{2}, lineInfo: []byte{3}}

	code := cloneCode(auto)
	if !bytes.Equal(code.insns, BpfProgramInsns(auto)) || !bytes.Equal(code.funcInfo, []byte{2}) || !bytes.Equal(code.lineInfo, []byte{3}) {
		t.Errorf("relocated program: insns %x, records %x and %x, want the program's insns and the load code's records", code.insns, code.funcInfo, code.lineInfo)
	}
	code = cloneCode(disabled)
	if !bytes.Equal(code.insns, BpfProgramInsns(disabled)) || code.funcInfo != nil || code.lineInfo != nil {
		t.Errorf("DISABLED program: insns %x, records %x and %x, want its own insns and no records", code.insns, code.funcInfo, code.lineInfo)
	}
}
