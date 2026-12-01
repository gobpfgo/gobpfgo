// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package bpf_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"syscall"
	"testing"

	"github.com/gobpfgo/gobpfgo/bpf"
	"github.com/gobpfgo/gobpfgo/internal/sys"
	"github.com/gobpfgo/gobpfgo/libbpf"
	"golang.org/x/sys/unix"
)

const (
	loadStrategyObject = progsDir + "/load_strategy.bpf.o"
	setInsnsObject     = progsDir + "/set_insns.bpf.o"

	// manualCalls is how many getppid calls fireManual makes.
	manualCalls = 3

	// verifierStatsMark is text the verifier log of a load at a nonzero
	// log level holds on every supported kernel.
	verifierStatsMark = "processed "

	// sockLen is the length set_insns.bpf.c's sock_len keeps of a
	// datagram, sockSetLen the length the tests rewrite it to keep, and
	// datagramLen the length of the datagram they send.
	sockLen     = 4
	sockSetLen  = 2
	datagramLen = 8

	// movImmR0 is the opcode of a 64-bit move of an immediate,
	// BPF_ALU64 | BPF_MOV | BPF_K.
	movImmR0 = 0xb7
)

// rewriteMovR0 returns a copy of insns in which the first move of the
// immediate from into r0 moves to, and fails the test when there is none.
// The instructions are in the native byte order of the little-endian
// targets: the opcode, then the destination register in the low nibble of
// the second byte, and the immediate in the last four bytes.
func rewriteMovR0(t *testing.T, insns []byte, from, to int32) []byte {
	t.Helper()

	out := bytes.Clone(insns)
	for off := 0; off+8 <= len(out); off += 8 {
		insn := out[off : off+8]
		if insn[0] == movImmR0 && insn[1]&0x0f == 0 && int32(binary.NativeEndian.Uint32(insn[4:])) == from {
			binary.NativeEndian.PutUint32(insn[4:], uint32(to))
			return out
		}
	}
	t.Fatalf("no move of %d into r0 in %x", from, insns)
	return nil
}

// logString returns the text of the kernel log in buf, up to its first
// NUL byte.
func logString(buf []byte) string {
	if end := bytes.IndexByte(buf, 0); end >= 0 {
		return string(buf[:end])
	}
	return string(buf)
}

// prepareObject prepares obj, skipping the test when the kernel refuses
// bpf() with EPERM or EACCES.
func prepareObject(t *testing.T, obj *bpf.Object) {
	t.Helper()

	if err := obj.Prepare(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Prepare: %v", err)
	}
}

// TestProgramSetters runs the program setters of the layer on
// load_strategy.bpf.o before the prepare, where each succeeds, and checks
// that the accessors return what they set: the type, the expected attach
// type, the flags, the instructions, the log level and buffer, the load
// strategy, autoload and autoattach. The core refuses a partial
// instruction, a log size past the end of its buffer and an unknown load
// strategy with EINVAL.
func TestProgramSetters(t *testing.T) {
	t.Parallel()

	obj := openObject(t, loadStrategyObject)
	auto, manual := obj.Program("xdp_auto"), obj.Program("tp_manual")
	if auto == nil || manual == nil {
		t.Fatalf("Program(xdp_auto) = %v, Program(tp_manual) = %v", auto, manual)
	}

	if err := auto.SetType(libbpf.BPF_PROG_TYPE_SOCKET_FILTER); err != nil {
		t.Fatalf("SetType: %v", err)
	}
	if got := auto.Type(); got != libbpf.BPF_PROG_TYPE_SOCKET_FILTER {
		t.Errorf("Type = %d after SetType, want %d", got, libbpf.BPF_PROG_TYPE_SOCKET_FILTER)
	}
	if err := auto.SetExpectedAttachType(libbpf.BPF_XDP_DEVMAP); err != nil {
		t.Fatalf("SetExpectedAttachType: %v", err)
	}
	if got := auto.ExpectedAttachType(); got != libbpf.BPF_XDP_DEVMAP {
		t.Errorf("ExpectedAttachType = %d after the set, want %d", got, libbpf.BPF_XDP_DEVMAP)
	}

	if got := auto.Flags(); got != 0 {
		t.Errorf("Flags at open = %#x, want 0", got)
	}
	for _, step := range []struct {
		name string
		call func(uint32) error
		arg  uint32
		want uint32
	}{
		{"SetFlags", auto.SetFlags, libbpf.BPF_F_SLEEPABLE, libbpf.BPF_F_SLEEPABLE},
		{"AddFlags", auto.AddFlags, libbpf.BPF_F_XDP_HAS_FRAGS, libbpf.BPF_F_SLEEPABLE | libbpf.BPF_F_XDP_HAS_FRAGS},
		{"ClearFlags", auto.ClearFlags, libbpf.BPF_F_SLEEPABLE, libbpf.BPF_F_XDP_HAS_FRAGS},
	} {
		if err := step.call(step.arg); err != nil {
			t.Fatalf("%s(%#x): %v", step.name, step.arg, err)
		}
		if got := auto.Flags(); got != step.want {
			t.Errorf("Flags after %s(%#x) = %#x, want %#x", step.name, step.arg, got, step.want)
		}
	}

	insns := rewriteMovR0(t, auto.Insns(), 2, 1)
	if err := auto.SetInsns(insns); err != nil {
		t.Fatalf("SetInsns: %v", err)
	}
	if got := auto.Insns(); !bytes.Equal(got, insns) || auto.InsnCnt() != len(insns)/8 {
		t.Errorf("Insns after SetInsns = %x (%d), want %x", got, auto.InsnCnt(), insns)
	}
	checkCoreErrno(t, "SetInsns with a partial instruction", auto.SetInsns(insns[:7]), syscall.EINVAL)

	if got := auto.LogLevel(); got != 0 {
		t.Errorf("LogLevel at open = %d, want 0", got)
	}
	if err := auto.SetLogLevel(2); err != nil {
		t.Fatalf("SetLogLevel: %v", err)
	}
	if got := auto.LogLevel(); got != 2 {
		t.Errorf("LogLevel = %d after SetLogLevel(2)", got)
	}
	if buf, size := auto.LogBuf(); buf != nil || size != 0 {
		t.Errorf("LogBuf at open = %d bytes, size %d, want nil and 0", len(buf), size)
	}
	logBuf := make([]byte, 4096)
	if err := auto.SetLogBuf(logBuf, 1024); err != nil {
		t.Fatalf("SetLogBuf: %v", err)
	}
	if buf, size := auto.LogBuf(); len(buf) != len(logBuf) || &buf[0] != &logBuf[0] || size != 1024 {
		t.Errorf("LogBuf = %d bytes, size %d, want the buffer set and 1024", len(buf), size)
	}
	checkCoreErrno(t, "SetLogBuf past the end", auto.SetLogBuf(logBuf, 8192), syscall.EINVAL)
	if err := auto.SetLogBuf(nil, 0); err != nil {
		t.Fatalf("SetLogBuf(nil, 0): %v", err)
	}
	if buf, size := auto.LogBuf(); buf != nil || size != 0 {
		t.Errorf("LogBuf after the reset = %d bytes, size %d, want nil and 0", len(buf), size)
	}

	if got := manual.LoadStrategy(); got != libbpf.BPF_PROG_LOAD_STRATEGY_MANUAL || manual.Autoload() {
		t.Errorf("tp_manual at open: strategy %d, autoload %v, want MANUAL and false", got, manual.Autoload())
	}
	for _, step := range []struct {
		name     string
		call     func() error
		strategy libbpf.BpfProgLoadStrategy
	}{
		{"SetLoadStrategy(AUTO)", func() error { return manual.SetLoadStrategy(libbpf.BPF_PROG_LOAD_STRATEGY_AUTO) }, libbpf.BPF_PROG_LOAD_STRATEGY_AUTO},
		{"SetAutoload(false)", func() error { return manual.SetAutoload(false) }, libbpf.BPF_PROG_LOAD_STRATEGY_DISABLED},
		{"SetAutoload(true)", func() error { return manual.SetAutoload(true) }, libbpf.BPF_PROG_LOAD_STRATEGY_AUTO},
		{"SetLoadStrategy(MANUAL)", func() error { return manual.SetLoadStrategy(libbpf.BPF_PROG_LOAD_STRATEGY_MANUAL) }, libbpf.BPF_PROG_LOAD_STRATEGY_MANUAL},
	} {
		if err := step.call(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		autoload := step.strategy == libbpf.BPF_PROG_LOAD_STRATEGY_AUTO
		if got := manual.LoadStrategy(); got != step.strategy || manual.Autoload() != autoload {
			t.Errorf("after %s: strategy %d, autoload %v, want %d and %v", step.name, got, manual.Autoload(), step.strategy, autoload)
		}
	}
	checkCoreErrno(t, "SetLoadStrategy of an unknown strategy", manual.SetLoadStrategy(99), syscall.EINVAL)

	if !auto.Autoattach() {
		t.Error("Autoattach at open = false, want true")
	}
	auto.SetAutoattach(false)
	if auto.Autoattach() {
		t.Error("Autoattach = true after SetAutoattach(false)")
	}
	auto.SetAutoattach(true)
	if !auto.Autoattach() {
		t.Error("Autoattach = false after SetAutoattach(true)")
	}
}

// TestProgramBeforePrepare checks the calls the core refuses on an object
// that is neither prepared nor loaded: Program.Load and Program.Clone are
// EINVAL, Clone with descriptor -1, and Object.PinMaps and
// Object.PinPrograms are ENOENT.
func TestProgramBeforePrepare(t *testing.T) {
	t.Parallel()

	obj := openObject(t, loadStrategyObject)
	manual := obj.Program("tp_manual")
	checkCoreErrno(t, "Load before Prepare", manual.Load(), syscall.EINVAL)
	fd, err := manual.Clone(nil)
	if fd != -1 {
		t.Errorf("Clone before Prepare returned descriptor %d, want -1", fd)
	}
	checkCoreErrno(t, "Clone before Prepare", err, syscall.EINVAL)

	dir := "/sys/fs/bpf/gobpfgo_unprepared"
	checkCoreErrno(t, "PinMaps before Prepare", obj.PinMaps(&dir), syscall.ENOENT)
	checkCoreErrno(t, "PinMaps(nil) before Prepare", obj.PinMaps(nil), syscall.ENOENT)
	checkCoreErrno(t, "PinPrograms before Load", obj.PinPrograms(dir), syscall.ENOENT)
}

// TestObjectPrepareManualLoad prepares load_strategy.bpf.o through the
// layer and loads its MANUAL program tp_manual with Program.Load before
// Object.Load. After Prepare no program has a descriptor, a second Prepare
// is the core EINVAL and so is a load strategy change, while the flags can
// still change. Object.Load then loads xdp_auto and keeps tp_manual's
// descriptor; a second Program.Load is EBUSY, Program.Load of an AUTO
// program EINVAL, and a flag change EBUSY, while a MANUAL program's log
// level can still change. tp_manual, attached to its tracepoint, counts
// this process's getppid calls in the prepared counts map. It needs root
// and skips when the kernel refuses bpf() with EPERM or EACCES.
func TestObjectPrepareManualLoad(t *testing.T) {
	obj := openObject(t, loadStrategyObject)
	auto, manual := obj.Program("xdp_auto"), obj.Program("tp_manual")
	prepareObject(t, obj)

	if auto.FD() != -1 || manual.FD() != -1 {
		t.Errorf("descriptors after Prepare = %d, %d, want -1", auto.FD(), manual.FD())
	}
	checkCoreErrno(t, "second Prepare", obj.Prepare(), syscall.EINVAL)
	checkCoreErrno(t, "SetLoadStrategy after Prepare", auto.SetLoadStrategy(libbpf.BPF_PROG_LOAD_STRATEGY_DISABLED), syscall.EINVAL)
	if err := auto.SetFlags(0); err != nil {
		t.Errorf("SetFlags after Prepare: %v", err)
	}

	if err := manual.Load(); err != nil {
		t.Fatalf("Program.Load after Prepare: %v", err)
	}
	fd := manual.FD()
	if fd < 0 {
		t.Fatalf("tp_manual descriptor %d after Program.Load", fd)
	}
	if err := obj.Load(); err != nil {
		t.Fatalf("Object.Load: %v", err)
	}
	if auto.FD() < 0 || manual.FD() != fd {
		t.Errorf("after Object.Load: xdp_auto descriptor %d, tp_manual %d, want a descriptor and %d", auto.FD(), manual.FD(), fd)
	}
	checkCoreErrno(t, "second Program.Load", manual.Load(), syscall.EBUSY)
	checkCoreErrno(t, "Program.Load of an AUTO program", auto.Load(), syscall.EINVAL)
	checkCoreErrno(t, "SetFlags after Load", auto.SetFlags(0), syscall.EBUSY)
	if err := manual.SetLogLevel(1); err != nil {
		t.Errorf("SetLogLevel of a MANUAL program after Load: %v", err)
	}

	fireManual(t, obj, manual)
	if got := counter(t, obj.Map("counts")); got < manualCalls {
		t.Errorf("counts = %d, want at least %d", got, manualCalls)
	}
}

// TestProgramLoadAfterObjectLoad loads load_strategy.bpf.o with Object.Load
// alone, which prepares it and leaves tp_manual unloaded, and then loads
// tp_manual with Program.Load: the kernel reports a tracepoint program. A
// Prepare after the load is the core EINVAL. It needs root.
func TestProgramLoadAfterObjectLoad(t *testing.T) {
	obj := loadObject(t, loadStrategyObject)
	manual := obj.Program("tp_manual")
	if fd := manual.FD(); fd != -1 {
		t.Errorf("tp_manual descriptor %d after Object.Load, want -1", fd)
	}
	if err := manual.Load(); err != nil {
		t.Fatalf("Program.Load after Object.Load: %v", err)
	}
	info, err := manual.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if libbpf.BpfProgType(info.Type) != libbpf.BPF_PROG_TYPE_TRACEPOINT {
		t.Errorf("kernel program type %d, want %d", info.Type, libbpf.BPF_PROG_TYPE_TRACEPOINT)
	}
	checkCoreErrno(t, "Prepare after Load", obj.Prepare(), syscall.EINVAL)
}

// fireManual limits tp_manual of load_strategy.bpf.o's obj to this
// process, attaches it to its tracepoint and calls getppid manualCalls
// times.
func fireManual(t *testing.T, obj *bpf.Object, manual *bpf.Program) {
	t.Helper()

	if err := obj.Map("target_tgid").Update(u32Key(0), u32Key(uint32(os.Getpid())), libbpf.BPF_ANY); err != nil {
		t.Fatalf("set target_tgid: %v", err)
	}
	link, err := manual.Attach()
	if err != nil {
		skipIfNotPermitted(t, "tracepoint attach", err)
		t.Fatalf("attach tp_manual: %v", err)
	}
	defer link.Destroy()
	for range manualCalls {
		unix.Getppid()
	}
}

// TestProgramClone clones programs of load_strategy.bpf.o through the
// layer after Prepare: xdp_auto, twice, and the MANUAL tp_manual, neither
// loaded. Each clone is a new descriptor the caller owns, which the kernel
// reports as a program of the program's type and another program each
// time, while the Programs keep descriptor -1. A clone with a log level
// and buffer in its options gets the verifier log there. Clones made
// before and after Object.Load stay loaded after Close, until the test
// closes them, and Clone after Close is ErrClosed with descriptor -1. It
// needs root.
func TestProgramClone(t *testing.T) {
	obj, err := bpf.OpenFile(loadStrategyObject, nil)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	defer obj.Close()
	auto, manual := obj.Program("xdp_auto"), obj.Program("tp_manual")
	prepareObject(t, obj)

	var fds []int
	t.Cleanup(func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	})
	clone := func(p *bpf.Program, opts *libbpf.BpfProgLoadOpts) int {
		t.Helper()
		fd, err := p.Clone(opts)
		if err != nil {
			t.Fatalf("Clone %s: %v", p.Name(), err)
		}
		fds = append(fds, fd)
		return fd
	}

	autoFD, again, manualFD := clone(auto, nil), clone(auto, nil), clone(manual, nil)
	if auto.FD() != -1 || manual.FD() != -1 {
		t.Errorf("Program descriptors after the clones = %d, %d, want -1", auto.FD(), manual.FD())
	}
	checkProgFD(t, autoFD, libbpf.BPF_PROG_TYPE_XDP)
	checkProgFD(t, again, libbpf.BPF_PROG_TYPE_XDP)
	checkProgFD(t, manualFD, libbpf.BPF_PROG_TYPE_TRACEPOINT)
	if id := fdinfo(t, autoFD)["prog_id"]; id == "" || id == fdinfo(t, again)["prog_id"] {
		t.Errorf("both clones of xdp_auto have program id %q, want two programs", id)
	}

	logBuf := make([]byte, 1<<16)
	clone(auto, &libbpf.BpfProgLoadOpts{LogLevel: 1, LogBuf: logBuf, LogSize: uint32(len(logBuf))})
	if !bytes.Contains(logBuf, []byte(verifierStatsMark)) {
		t.Errorf("the clone's log buffer lacks %q: %q", verifierStatsMark, logString(logBuf))
	}

	if err := obj.Load(); err != nil {
		t.Fatalf("Object.Load: %v", err)
	}
	checkProgFD(t, clone(auto, nil), libbpf.BPF_PROG_TYPE_XDP)
	obj.Close()
	for _, fd := range fds {
		if _, ok := fdinfo(t, fd)["prog_type"]; !ok {
			t.Errorf("clone descriptor %d is no program after Close", fd)
		}
	}
	if fd, err := auto.Clone(nil); fd != -1 || !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("Clone after Close = %d, %v, want -1 and ErrClosed", fd, err)
	}
}

// checkProgFD fails the test unless the kernel reports fd as a program of
// progType.
func checkProgFD(t *testing.T, fd int, progType libbpf.BpfProgType) {
	t.Helper()

	if got, want := fdinfo(t, fd)["prog_type"], strconv.Itoa(int(progType)); got != want {
		t.Errorf("descriptor %d: prog_type %q, want %s", fd, got, want)
	}
}

// TestProgramLogLevelLoad loads xdp_auto of load_strategy.bpf.o with a log
// buffer of its own, set with SetLogBuf, once at level 1, which writes the
// verifier log of the successful load there, and once at level 0, which
// asks the kernel for no log, so the buffer stays empty. It needs root.
func TestProgramLogLevelLoad(t *testing.T) {
	for _, level := range []uint32{1, 0} {
		logBuf := make([]byte, 1<<16)
		obj := openObject(t, loadStrategyObject)
		auto := obj.Program("xdp_auto")
		if err := auto.SetLogLevel(level); err != nil {
			t.Fatalf("SetLogLevel(%d): %v", level, err)
		}
		if err := auto.SetLogBuf(logBuf, uintptr(len(logBuf))); err != nil {
			t.Fatalf("SetLogBuf: %v", err)
		}
		if err := obj.Load(); err != nil {
			skipIfNotPermitted(t, "bpf()", err)
			t.Fatalf("Load at level %d: %v", level, err)
		}
		if logged := bytes.Contains(logBuf, []byte(verifierStatsMark)); logged != (level != 0) {
			t.Errorf("level %d: the buffer holds the verifier statistics %v, want %v: %q",
				level, logged, level != 0, logString(logBuf))
		}
	}
}

// TestProgramFailedLoad turns on xdp_rejected of load_strategy.bpf.o,
// which the verifier refuses, with a log buffer of its own. Object.Load
// fails with the verifier's EACCES, whose log the program's buffer holds
// too. Afterwards Clone and Program.Load are the core EINVAL, as libbpf
// refuses an object whose load failed. The verifier refuses the program
// with EACCES, so only the prepare skips the test, when the kernel refuses
// bpf() with EPERM or EACCES. It needs root.
func TestProgramFailedLoad(t *testing.T) {
	obj := openObject(t, loadStrategyObject)
	rejected := obj.Program("xdp_rejected")
	logBuf := make([]byte, 1<<16)
	if err := rejected.SetAutoload(true); err != nil {
		t.Fatalf("SetAutoload: %v", err)
	}
	if err := rejected.SetLogBuf(logBuf, uintptr(len(logBuf))); err != nil {
		t.Fatalf("SetLogBuf: %v", err)
	}
	prepareObject(t, obj)

	var coreErr *libbpf.Error
	if err := obj.Load(); !errors.As(err, &coreErr) || coreErr.Errno != syscall.EACCES {
		t.Fatalf("Load = %v, want the verifier's EACCES", err)
	}
	log := logString(logBuf)
	if log == "" || coreErr.Log != "xdp_rejected: "+log {
		t.Errorf("the buffer holds %q and the error log is %q, want the error to carry the buffer's log", log, coreErr.Log)
	}

	fd, err := obj.Program("xdp_auto").Clone(nil)
	if fd != -1 {
		unix.Close(fd)
		t.Errorf("Clone after a failed load returned descriptor %d, want -1", fd)
	}
	checkCoreErrno(t, "Clone after a failed load", err, syscall.EINVAL)
	checkCoreErrno(t, "Program.Load after a failed load", obj.Program("tp_manual").Load(), syscall.EINVAL)
}

// TestProgramSetTypeLoad gives xdp_untyped of load_strategy.bpf.o, whose
// section selects no type, the XDP type and expected attach type with
// SetType and SetExpectedAttachType, turns it on with SetAutoload and
// loads it: the kernel reports an XDP program. After the load each setter
// is the core EBUSY, and the load strategy setters EINVAL. It needs root.
func TestProgramSetTypeLoad(t *testing.T) {
	obj := openObject(t, loadStrategyObject)
	untyped := obj.Program("xdp_untyped")
	if got := untyped.Type(); got != libbpf.BPF_PROG_TYPE_UNSPEC {
		t.Fatalf("xdp_untyped opens with type %d, want BPF_PROG_TYPE_UNSPEC", got)
	}
	for name, err := range map[string]error{
		"SetType":               untyped.SetType(libbpf.BPF_PROG_TYPE_XDP),
		"SetExpectedAttachType": untyped.SetExpectedAttachType(libbpf.BPF_XDP),
		"SetAutoload":           untyped.SetAutoload(true),
	} {
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}
	info, err := untyped.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if libbpf.BpfProgType(info.Type) != libbpf.BPF_PROG_TYPE_XDP {
		t.Errorf("kernel program type %d, want %d", info.Type, libbpf.BPF_PROG_TYPE_XDP)
	}

	for name, c := range map[string]struct {
		err   error
		errno syscall.Errno
	}{
		"SetType":               {untyped.SetType(libbpf.BPF_PROG_TYPE_SOCKET_FILTER), syscall.EBUSY},
		"SetExpectedAttachType": {untyped.SetExpectedAttachType(libbpf.BPF_XDP_DEVMAP), syscall.EBUSY},
		"SetFlags":              {untyped.SetFlags(0), syscall.EBUSY},
		"AddFlags":              {untyped.AddFlags(libbpf.BPF_F_XDP_HAS_FRAGS), syscall.EBUSY},
		"ClearFlags":            {untyped.ClearFlags(libbpf.BPF_F_XDP_HAS_FRAGS), syscall.EBUSY},
		"SetInsns":              {untyped.SetInsns(untyped.Insns()), syscall.EBUSY},
		"SetLogLevel":           {untyped.SetLogLevel(1), syscall.EBUSY},
		"SetLogBuf":             {untyped.SetLogBuf(nil, 0), syscall.EBUSY},
		"SetAutoload":           {untyped.SetAutoload(false), syscall.EINVAL},
		"SetLoadStrategy":       {untyped.SetLoadStrategy(libbpf.BPF_PROG_LOAD_STRATEGY_AUTO), syscall.EINVAL},
	} {
		checkCoreErrno(t, name+" after Load", c.err, c.errno)
	}
}

// TestProgramSetInsnsLoad rewrites the length sock_len of set_insns.bpf.o
// keeps of a datagram from 4 to 2 bytes with SetInsns: before Prepare, in
// the program's own instructions, and after it, in the final code. Each
// load lets 2 of the 8 bytes of a datagram through, where the compiled
// program lets 4 through. After the load SetInsns is the core EBUSY. It
// needs root.
func TestProgramSetInsnsLoad(t *testing.T) {
	compiled := loadObject(t, setInsnsObject)
	if got := receivedLen(t, compiled.Program("sock_len")); got != sockLen {
		t.Fatalf("the compiled sock_len lets %d bytes through, want %d", got, sockLen)
	}

	for _, prepare := range []bool{false, true} {
		obj := openObject(t, setInsnsObject)
		prog := obj.Program("sock_len")
		if prepare {
			prepareObject(t, obj)
		}
		if err := prog.SetInsns(rewriteMovR0(t, prog.Insns(), sockLen, sockSetLen)); err != nil {
			t.Fatalf("SetInsns (prepared %v): %v", prepare, err)
		}
		if err := obj.Load(); err != nil {
			skipIfNotPermitted(t, "bpf()", err)
			t.Fatalf("Load (prepared %v): %v", prepare, err)
		}
		if got := receivedLen(t, prog); got != sockSetLen {
			t.Errorf("prepared %v: sock_len lets %d bytes through, want %d", prepare, got, sockSetLen)
		}
		checkCoreErrno(t, "SetInsns after Load", prog.SetInsns(prog.Insns()), syscall.EBUSY)
	}
}

// receivedLen attaches the socket filter prog to the receiving end of a new
// datagram socket pair, sends datagramLen bytes through it and returns how
// many arrived.
func receivedLen(t *testing.T, prog *bpf.Program) int {
	t.Helper()

	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(sv[0])
	defer unix.Close(sv[1])
	if err := unix.SetsockoptInt(sv[1], unix.SOL_SOCKET, unix.SO_ATTACH_BPF, prog.FD()); err != nil {
		t.Fatalf("attach %s: %v", prog.Name(), err)
	}
	data := make([]byte, datagramLen)
	copy(data, "gobpfgo")
	if _, err := unix.Write(sv[0], data); err != nil {
		t.Fatalf("send: %v", err)
	}
	buf := make([]byte, 64)
	n, _, err := unix.Recvfrom(sv[1], buf, unix.MSG_DONTWAIT)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	return n
}

// progMapIDs returns the ids of the maps the kernel lists for p.
func progMapIDs(t *testing.T, p *bpf.Program) []uint32 {
	t.Helper()

	info, err := sys.ProgInfoByFD(p.FD())
	if err != nil {
		t.Fatalf("%s info: %v", p.Name(), err)
	}
	return info.MapIDs
}

// mapID returns the kernel id of the loaded m.
func mapID(t *testing.T, m *bpf.Map) uint32 {
	t.Helper()

	info, err := m.Info()
	if err != nil {
		t.Fatalf("%s info: %v", m.Name(), err)
	}
	return info.ID
}

// TestProgramBindMapLoad checks that BindMap forwards both descriptors to
// the core. Before Load neither has one, and BindMap returns exactly the
// core's error for -1 and -1, the kernel's EBADF, as a nil Program does
// with a loaded Map. After Load, xdp_plain of map_calls.bpf.o, which the
// Load bound to the two read-only data maps, takes counts, which no program
// uses, and the counts map of kprobe.bpf.o, another Object, since the kernel
// binds any map to any program: it lists both after the read-only data
// maps. A map the Load did not create holds a placeholder, which the kernel
// refuses with EINVAL.
func TestProgramBindMapLoad(t *testing.T) {
	obj := openObject(t, mapCallsObject)
	plain, counts, events := obj.Program("xdp_plain"), obj.Map("counts"), obj.Map("events")
	if err, coreErr := plain.BindMap(counts), libbpf.BpfProgBindMap(-1, -1); coreErr == nil || !reflect.DeepEqual(err, coreErr) {
		t.Errorf("BindMap before Load = %v, want the core's %v", err, coreErr)
	}
	if err := events.SetAutocreate(false); err != nil {
		t.Fatalf("SetAutocreate: %v", err)
	}
	if err := obj.Load(); err != nil {
		skipIfNotPermitted(t, "bpf()", err)
		t.Fatalf("Load: %v", err)
	}
	other := loadObject(t, kprobeObject)

	err, coreErr := (*bpf.Program)(nil).BindMap(counts), libbpf.BpfProgBindMap(-1, counts.FD())
	if coreErr == nil || !reflect.DeepEqual(err, coreErr) {
		t.Errorf("nil Program BindMap = %v, want the core's %v", err, coreErr)
	}
	want := progMapIDs(t, plain)
	for _, m := range []*bpf.Map{counts, other.Map("counts")} {
		if err := plain.BindMap(m); err != nil {
			t.Fatalf("BindMap: %v", err)
		}
		want = append(want, mapID(t, m))
	}
	if got := progMapIDs(t, plain); len(want) != 4 || !slices.Equal(got, want) {
		t.Errorf("xdp_plain map ids %v, want the two read-only data maps and both counts maps, %v", got, want)
	}
	checkCoreErrno(t, "BindMap of a map the Load did not create", plain.BindMap(events), syscall.EINVAL)
}

// TestProgramBindMapClosedMap checks that BindMap returns ErrClosed for a
// Map whose Object is closed, while the Program's Object is open.
func TestProgramBindMapClosedMap(t *testing.T) {
	t.Parallel()

	obj := openObject(t, mapCallsObject)
	other := openObject(t, kprobeObject)
	counts := other.Map("counts")
	if err := other.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := obj.Program("xdp_plain").BindMap(counts); !errors.Is(err, bpf.ErrClosed) {
		t.Errorf("BindMap of a closed Object's Map = %v, want ErrClosed", err)
	}
}
