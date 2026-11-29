// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// prepareTwiceLog ends the log of a refused second prepare, as
// loadTwiceLog does that of a refused second load.
const prepareTwiceLog = "prepare loading can't be attempted twice"

// checkObjectError requires err to be an *Error with op and errno whose log
// contains log.
func checkObjectError(t *testing.T, what string, err error, op string, errno unix.Errno, log string) {
	t.Helper()

	var e *Error
	if !errors.As(err, &e) || e.Op != op || e.Errno != errno || !strings.Contains(e.Log, log) {
		t.Errorf("%s: error = %#v, want op %s, %v and %q in the log", what, err, op, errno, log)
	}
}

// TestBpfObjectPreparePreconditions checks the errors BpfObjectPrepare
// returns before it touches the object: a nil or closed object, and one a
// prepare or a load ran on, which keeps its BTF as it is.
func TestBpfObjectPreparePreconditions(t *testing.T) {
	const op = "bpf_object__prepare"

	checkObjectError(t, "nil object", BpfObjectPrepare(nil), op, unix.EINVAL, "")
	for _, state := range []objState{objPrepared, objLoaded} {
		obj := openProg(t, "kprobe.bpf.o")
		obj.state = state
		types := obj.btf.NumTypes()
		checkObjectError(t, "prepared object", BpfObjectPrepare(obj), op, unix.EINVAL, "object 'kprobe': "+prepareTwiceLog)
		if obj.btf.NumTypes() != types {
			t.Errorf("state %d: BTF has %d types after the refused prepare, want %d", state, obj.btf.NumTypes(), types)
		}
	}

	obj := openProg(t, "kprobe.bpf.o")
	BpfObjectClose(obj)
	checkObjectError(t, "closed object", BpfObjectPrepare(obj), op, unix.EINVAL, "object is closed")
}

// TestBpfObjectPrepareFailure fails the prepare of a struct_ops map whose
// function pointer member holds bytes without a program, which happens
// before any system call, through BpfObjectPrepare and through the prepare
// BpfObjectLoad runs. The error carries the op of the call made, the object
// can neither be prepared nor loaded afterwards, and its maps keep no
// descriptor.
func TestBpfObjectPrepareFailure(t *testing.T) {
	for _, call := range []struct {
		op string
		fn func(*BpfObject) error
	}{
		{"bpf_object__prepare", BpfObjectPrepare},
		{"bpf_object__load", BpfObjectLoad},
	} {
		t.Run(call.op, func(t *testing.T) {
			obj := structOpsCasesObject(t, "cases_ok")
			m := BpfObjectFindMapByName(obj, "cases_ok")
			value := BpfMapInitialValue(m)
			value[len(value)-8] = 1 // other, the last member

			checkObjectError(t, "failed prepare", call.fn(obj), call.op, unix.ENOTSUP, "member other is not a struct_ops program")
			checkObjectError(t, "load after", BpfObjectLoad(obj), "bpf_object__load", unix.EINVAL, loadTwiceLog)
			checkObjectError(t, "prepare after", BpfObjectPrepare(obj), "bpf_object__prepare", unix.EINVAL, prepareTwiceLog)
			if fd := BpfMapFD(m); fd != -1 {
				t.Errorf("map descriptor %d after the failed prepare, want -1", fd)
			}
		})
	}
}

// TestCallerOp checks that the prepare's own errors take the op of the call
// made, while a step's error, or an error of another type, stays as it is.
func TestCallerOp(t *testing.T) {
	err := callerOp(&Error{Op: "bpf_object__load", Errno: unix.EINVAL}, "bpf_object__prepare")
	checkObjectError(t, "object error", err, "bpf_object__prepare", unix.EINVAL, "")
	err = callerOp(&Error{Op: "bpf_btf_load", Errno: unix.EPERM}, "bpf_object__prepare")
	checkObjectError(t, "step error", err, "bpf_btf_load", unix.EPERM, "")
	if err := callerOp(unix.EINVAL, "bpf_object__prepare"); err != unix.EINVAL {
		t.Errorf("errno = %v, want it unchanged", err)
	}
}

// TestOpenKernelLogOpts checks the kernel log options at open: a size
// without a buffer, past the buffer or above math.MaxUint32 is EINVAL, and
// a valid buffer and level reach the object, whose programs all start with
// the level.
func TestOpenKernelLogOpts(t *testing.T) {
	buf := make([]byte, 16)
	for _, tc := range []struct {
		name string
		opts BpfObjectOpenOpts
	}{
		{"size without buffer", BpfObjectOpenOpts{KernelLogSize: 4}},
		{"size past buffer", BpfObjectOpenOpts{KernelLogBuf: buf, KernelLogSize: 17}},
		{"size above UINT_MAX", BpfObjectOpenOpts{KernelLogBuf: buf, KernelLogSize: math.MaxUint32 + 1}},
	} {
		_, err := BpfObjectOpenFile(progsDir+"/"+loadStrategyObject, &tc.opts)
		checkObjectError(t, tc.name, err, "bpf_object__open", unix.EINVAL, "")
	}

	obj := openProgOpts(t, loadStrategyObject, &BpfObjectOpenOpts{KernelLogBuf: buf, KernelLogSize: 8, KernelLogLevel: 2})
	if len(obj.logBuf) != len(buf) || obj.logSize != 8 || obj.logLevel != 2 {
		t.Errorf("object log = %d bytes, size %d, level %d, want %d, 8 and 2", len(obj.logBuf), obj.logSize, obj.logLevel, len(buf))
	}
	for p := BpfObjectNextProgram(obj, nil); p != nil; p = BpfObjectNextProgram(obj, p) {
		if got := BpfProgramLogLevel(p); got != 2 {
			t.Errorf("%s: log level %d, want the object's 2", BpfProgramName(p), got)
		}
	}
	openProgOpts(t, loadStrategyObject, &BpfObjectOpenOpts{KernelLogBuf: buf})
}

// TestProgLogBuf checks which buffer a load that asks for a log gets: the
// program's own, then the object's, each cut to the size given, and
// otherwise one of the load's own, libbpf's 16 MiB first and twice the
// last own size after that.
func TestProgLogBuf(t *testing.T) {
	objBuf, progBuf := make([]byte, 32), make([]byte, 16)
	obj := &BpfObject{logBuf: objBuf, logSize: 24}
	p := &BpfProgram{obj: obj, logBuf: progBuf, logSize: 8}

	if got, own := kernelLogBuf(progLogBuf(obj, p), 0); len(got) != 8 || &got[0] != &progBuf[0] || own {
		t.Errorf("program buffer: got %d bytes, own %v, want the program's first 8", len(got), own)
	}
	p.logBuf, p.logSize = nil, 0
	if got, own := kernelLogBuf(progLogBuf(obj, p), 0); len(got) != 24 || &got[0] != &objBuf[0] || own {
		t.Errorf("object buffer: got %d bytes, own %v, want the object's first 24", len(got), own)
	}
	obj.logSize = 0
	got, own := kernelLogBuf(progLogBuf(obj, p), 0)
	if len(got) != kernelLogSize || kernelLogSize != 1<<24-1 || !own {
		t.Errorf("own buffer: got %d bytes, own %v, want one of its own of %d", len(got), own, 1<<24-1)
	}
	if got, _ := kernelLogBuf(nil, kernelLogSize); len(got) != 2*kernelLogSize {
		t.Errorf("grown buffer: got %d bytes, want %d", len(got), 2*kernelLogSize)
	}
}

// TestRetryLogENOSPC checks when a load tries again with a larger buffer:
// only on ENOSPC, only for a buffer of the load's own, and only while twice
// its size fits 32 bits.
func TestRetryLogENOSPC(t *testing.T) {
	small, large := make([]byte, 8), make([]byte, math.MaxUint32/2+1)
	for _, tc := range []struct {
		name string
		err  error
		own  bool
		buf  []byte
		want bool
	}{
		{"own buffer full", unix.ENOSPC, true, small, true},
		{"caller buffer full", unix.ENOSPC, false, small, false},
		{"other error", unix.EACCES, true, small, false},
		{"own buffer at the limit", unix.ENOSPC, true, large, false},
	} {
		if got := retryLogENOSPC(tc.err, tc.own, tc.buf); got != tc.want {
			t.Errorf("%s: retry %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestSetInsnsBeforePrepare replaces each program of objects with and
// without subprograms and relocations by no instructions and by a single
// exit before the prepare, which must refuse what no longer fits instead
// of reading past the copy. An empty program that the prepare accepts is
// refused by the load with EINVAL.
func TestSetInsnsBeforePrepare(t *testing.T) {
	exit := []byte{0x95, 0, 0, 0, 0, 0, 0, 0}
	for _, name := range []string{setInsnsObject, "subprog.bpf.o", loadStrategyObject} {
		for _, insns := range [][]byte{nil, exit} {
			for i := range openProg(t, name).programs {
				obj := openProg(t, name)
				p := obj.programs[i]
				mustSucceed(t, "set the instructions of "+BpfProgramName(p), BpfProgramSetInsns(p, insns))
				if err := BpfObjectLoad(obj); err == nil && insns == nil && BpfProgramAutoload(p) {
					t.Errorf("%s %s: empty program loaded", name, BpfProgramName(p))
				}
			}
		}
	}
}

// TestLoadProgramNoInsns checks that a program BpfProgramSetInsns left
// without instructions fails its load with EINVAL before the kernel.
func TestLoadProgramNoInsns(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	p := findProgram(t, obj, "xdp_auto")
	mustSucceed(t, "set no instructions", BpfProgramSetInsns(p, nil))
	err := loadProgram(obj, &progCode{prog: p, insns: p.insns}, []byte("GPL\x00"))
	checkObjectError(t, "no instructions", err, "bpf_object__load", unix.EINVAL, "no instructions")
}

// TestBpfProgramSetInsns checks the instruction setter: a nil program, a
// closed object and a partial instruction are EINVAL, the program keeps a
// copy, an empty slice leaves it without instructions, after a prepare the
// code the load sends changes too, and once the object is loaded every
// program, MANUAL included, is EBUSY.
func TestBpfProgramSetInsns(t *testing.T) {
	const op = "bpf_program__set_insns"
	insns := []byte{0xb7, 0, 0, 0, 2, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0}

	checkProgramError(t, BpfProgramSetInsns(nil, insns), op, unix.EINVAL)
	obj := openProg(t, loadStrategyObject)
	auto, manual := findProgram(t, obj, "xdp_auto"), findProgram(t, obj, "tp_manual")
	checkProgramError(t, BpfProgramSetInsns(auto, insns[:7]), op, unix.EINVAL)

	mustSucceed(t, "set", BpfProgramSetInsns(auto, insns))
	insns[4] = 3
	if got := BpfProgramInsns(auto); BpfProgramInsnCnt(auto) != 2 || got[4] != 2 {
		t.Errorf("instructions %x, want a copy of the two set", got)
	}
	mustSucceed(t, "set empty", BpfProgramSetInsns(auto, []byte{}))
	if BpfProgramInsnCnt(auto) != 0 || BpfProgramInsns(auto) != nil {
		t.Errorf("instructions %x after an empty set, want none", BpfProgramInsns(auto))
	}

	obj.state = objPrepared
	auto.loadCode = &progCode{prog: auto}
	mustSucceed(t, "set after the prepare", BpfProgramSetInsns(auto, insns))
	if !bytes.Equal(auto.loadCode.insns, insns) || &auto.loadCode.insns[0] != &BpfProgramInsns(auto)[0] {
		t.Errorf("load code %x after the prepare, want the program's instructions %x", auto.loadCode.insns, insns)
	}

	obj.state = objLoaded
	checkProgramError(t, BpfProgramSetInsns(auto, insns), op, unix.EBUSY)
	checkProgramError(t, BpfProgramSetInsns(manual, insns), op, unix.EBUSY)
	BpfObjectClose(obj)
	checkProgramError(t, BpfProgramSetInsns(auto, insns), op, unix.EINVAL)
}

// TestBpfProgramLogSetters checks the log level and buffer setters: a nil
// program, a closed object, a buffer without a size or the other way
// around, a size past the buffer and one above math.MaxUint32 are EINVAL;
// a prepared object takes both; a loaded object refuses them with EBUSY
// except for a MANUAL program; nil and 0 give the log back to the object.
func TestBpfProgramLogSetters(t *testing.T) {
	const levelOp, bufOp = "bpf_program__set_log_level", "bpf_program__set_log_buf"
	buf := make([]byte, 16)

	checkProgramError(t, BpfProgramSetLogLevel(nil, 1), levelOp, unix.EINVAL)
	checkProgramError(t, BpfProgramSetLogBuf(nil, buf, 16), bufOp, unix.EINVAL)
	if got, size := BpfProgramLogBuf(nil); got != nil || size != 0 || BpfProgramLogLevel(nil) != 0 {
		t.Errorf("nil program log = %v, %d, level %d, want none", got, size, BpfProgramLogLevel(nil))
	}

	obj := openProg(t, loadStrategyObject)
	auto, manual := findProgram(t, obj, "xdp_auto"), findProgram(t, obj, "tp_manual")
	for name, tc := range map[string]struct {
		buf  []byte
		size uintptr
	}{
		"buffer without size": {buf, 0},
		"empty buffer":        {[]byte{}, 0},
		"size without buffer": {nil, 4},
		"size past buffer":    {buf, 17},
		"size above UINT_MAX": {buf, math.MaxUint32 + 1},
	} {
		if err := BpfProgramSetLogBuf(auto, tc.buf, tc.size); errnoOf(err) != unix.EINVAL {
			t.Errorf("%s: error %v, want EINVAL", name, err)
		}
	}

	obj.state = objPrepared
	mustSucceed(t, "level after the prepare", BpfProgramSetLogLevel(auto, 2))
	mustSucceed(t, "buffer after the prepare", BpfProgramSetLogBuf(auto, buf, 8))
	if got, size := BpfProgramLogBuf(auto); &got[0] != &buf[0] || size != 8 || BpfProgramLogLevel(auto) != 2 {
		t.Errorf("log = %d bytes, size %d, level %d, want the buffer set, 8 and 2", len(got), size, BpfProgramLogLevel(auto))
	}

	obj.state = objLoaded
	checkProgramError(t, BpfProgramSetLogLevel(auto, 1), levelOp, unix.EBUSY)
	checkProgramError(t, BpfProgramSetLogBuf(auto, nil, 0), bufOp, unix.EBUSY)
	mustSucceed(t, "MANUAL level after the load", BpfProgramSetLogLevel(manual, 1))
	mustSucceed(t, "MANUAL buffer after the load", BpfProgramSetLogBuf(manual, buf, 16))
	mustSucceed(t, "MANUAL buffer reset", BpfProgramSetLogBuf(manual, nil, 0))
	if got, size := BpfProgramLogBuf(manual); got != nil || size != 0 {
		t.Errorf("log after the reset = %d bytes, size %d, want none", len(got), size)
	}

	BpfObjectClose(obj)
	checkProgramError(t, BpfProgramSetLogLevel(manual, 1), levelOp, unix.EINVAL)
	checkProgramError(t, BpfProgramSetLogBuf(manual, buf, 16), bufOp, unix.EINVAL)
}

// TestBpfProgramAutoattach checks that every program opens with autoattach
// on, that the setter changes it in any state, and that a nil program
// reports false and is ignored.
func TestBpfProgramAutoattach(t *testing.T) {
	obj := openProg(t, loadStrategyObject)
	for p := BpfObjectNextProgram(obj, nil); p != nil; p = BpfObjectNextProgram(obj, p) {
		if !BpfProgramAutoattach(p) {
			t.Errorf("%s: autoattach off after the open", BpfProgramName(p))
		}
	}

	p := findProgram(t, obj, "xdp_auto")
	BpfProgramSetAutoattach(p, false)
	if BpfProgramAutoattach(p) {
		t.Error("autoattach on after it was turned off")
	}
	obj.state = objLoaded
	BpfProgramSetAutoattach(p, true)
	if !BpfProgramAutoattach(p) {
		t.Error("autoattach off after it was turned on after the load")
	}

	BpfProgramSetAutoattach(nil, true)
	if BpfProgramAutoattach(nil) {
		t.Error("nil program reports autoattach")
	}
}

// TestPrepareSettersMatchOracle calls every program setter, and the map
// autocreate setter, with the value it already has on load_strategy.bpf.o
// in the open, prepared and loaded states, and compares the errnos with
// those libbpf returned in the prepare scenario. The setters only read the
// state, so the test sets it instead of preparing. The program pins need a
// pin root on bpffs and a loaded program, which TestPrepareOracleSteps
// compares.
func TestPrepareSettersMatchOracle(t *testing.T) {
	f := readPrepareOracle(t)

	obj := openProg(t, loadStrategyObject)
	for _, step := range []struct {
		state objState
		want  prSetters
	}{
		{objOpen, f.Prepare.OpenSetters},
		{objPrepared, f.Prepare.PreparedSetters},
		{objLoaded, f.Prepare.LoadedSetters},
	} {
		obj.state = step.state
		counts := BpfObjectFindMapByName(obj, "counts")
		compareOracle(t, "xdp_auto", prProgSettersOf(findProgram(t, obj, "xdp_auto")), step.want.Auto)
		compareOracle(t, "tp_manual", prProgSettersOf(findProgram(t, obj, "tp_manual")), step.want.Manual)
		compareOracle(t, "counts autocreate", errno32(BpfMapSetAutocreate(counts, BpfMapAutocreate(counts))), step.want.MapSetAutocreate)
	}
}
