// SPDX-License-Identifier: LGPL-2.1-only
// gobpfgo-origin: original

//go:build linux && (amd64 || arm64)

package libbpf

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// loadPhPrograms opens prog_handlers.bpf.o, turns on the programs names and
// loads it, skipping the test when bpf() is not permitted. The object is
// closed when the test ends.
func loadPhPrograms(t *testing.T, names ...string) *BpfObject {
	t.Helper()

	obj := openPhObject(t)
	for _, name := range names {
		mustSucceed(t, "set autoload", BpfProgramSetAutoload(findProgram(t, obj, name), true))
	}
	loadOrSkip(t, obj)
	return obj
}

// attachAndCount attaches p through BpfProgramAttach, which must return a
// link with a descriptor, makes phCalls getpid calls and requires p to
// have counted them in slot of obj, which counts only this process.
func attachAndCount(t *testing.T, obj *BpfObject, p *BpfProgram, slot uint32) {
	t.Helper()

	setMapU32(t, obj, "target_tgid", uint32(unix.Getpid()))
	link, err := BpfProgramAttach(p)
	if err != nil {
		t.Fatalf("attach %s: %v", BpfProgramName(p), err)
	}
	defer destroyLink(t, link)
	if BpfLinkFD(link) < 0 {
		t.Fatalf("link of %s has descriptor %d", BpfProgramName(p), BpfLinkFD(link))
	}
	for range phCalls {
		unix.Getpid()
	}
	if got := phCount(t, obj, slot); got < phCalls {
		t.Errorf("%s counted %d getpid calls, want at least %d", BpfProgramName(p), got, phCalls)
	}
}

// TestProgHandlerLoadAttachTracepoint registers a tracepoint handler for
// "gobpfgo_handler/" whose ProgAttachFn attaches through
// BpfProgramAttachTracepoint, opens the object and unregisters the
// handler: the program keeps its copy, so the load runs the handler's
// ProgPrepareLoadFn and BpfProgramAttach returns the tracepoint link,
// which counts getpid calls.
func TestProgHandlerLoadAttachTracepoint(t *testing.T) {
	r := &phRecorder{}
	id := registerHandler(t, new(phSlashSec), BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{
		Cookie: phCookieSlash, ProgPrepareLoadFn: r.prepareRecord, ProgAttachFn: r.attachSection,
	})
	obj := openPhObject(t)
	mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(id))
	p := findProgram(t, obj, phSlashProg)
	mustSucceed(t, "set autoload", BpfProgramSetAutoload(p, true))

	r.begin()
	loadOrSkip(t, obj)
	if calls := r.end(); len(calls) != 1 || calls[0].Fn != "prepare" || calls[0].Cookie != phCookieSlash {
		t.Errorf("load callbacks = %+v, want one prepare call with the slash cookie", calls)
	}
	checkKernelProgType(t, p, BPF_PROG_TYPE_TRACEPOINT)
	attachAndCount(t, obj, p, phSlashSlot)
}

// TestProgHandlerLoadFallback attaches handler_other, whose section
// "gobpfgo_handlerx" neither the table nor a section handler knows,
// through the fallback handler's ProgAttachFn.
func TestProgHandlerLoadFallback(t *testing.T) {
	r := &phRecorder{}
	registerHandler(t, nil, BPF_PROG_TYPE_TRACEPOINT, 0, &LibbpfProgHandlerOpts{Cookie: phCookieFallback, ProgAttachFn: r.attachGetpid})
	obj := loadPhPrograms(t, phOtherProg)

	p := findProgram(t, obj, phOtherProg)
	checkKernelProgType(t, p, BPF_PROG_TYPE_TRACEPOINT)
	attachAndCount(t, obj, p, phOtherSlot)
}

// TestProgHandlerLoadNoAttachFn checks that BpfProgramAttach returns
// EOPNOTSUPP for a loaded program whose handler has no ProgAttachFn.
func TestProgHandlerLoadNoAttachFn(t *testing.T) {
	registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, nil)
	obj := loadPhPrograms(t, phXdpProg)

	link, err := BpfProgramAttach(findProgram(t, obj, phXdpProg))
	checkAttachError(t, link, err, "bpf_program__attach", unix.EOPNOTSUPP)
}

// TestProgHandlerPrepareLoadLogDropped gives the load a log buffer and
// level from the ProgPrepareLoadFn: the object load takes the log from the
// program, as libbpf does, so the buffer stays empty and the program's
// level unchanged.
func TestProgHandlerPrepareLoadLogDropped(t *testing.T) {
	logBuf := make([]byte, 4096)
	prepare := func(_ *BpfProgram, opts *BpfProgLoadOpts, _ int64) error {
		opts.LogLevel, opts.LogBuf, opts.LogSize = 1, logBuf, uint32(len(logBuf))
		return nil
	}
	registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{ProgPrepareLoadFn: prepare})
	obj := loadPhPrograms(t, phXdpProg)

	if !bytes.Equal(logBuf, make([]byte, len(logBuf))) {
		t.Errorf("the load wrote the callback's log buffer: %q", strings.TrimRight(string(logBuf), "\x00"))
	}
	if level := BpfProgramLogLevel(findProgram(t, obj, phXdpProg)); level != 0 {
		t.Errorf("program log level = %d, want 0", level)
	}
}

// TestProgHandlerPrepareLoadClone clones handler_xdp under a handler whose
// ProgPrepareLoadFn gives it BPF_XDP_DEVMAP and a log at level 1: the
// clone's log buffer gets the verifier's log and a devmap takes the
// clone, while a clone whose options ask for BPF_XDP keeps it, as the
// caller's expected attach type is applied after the callback, and a
// devmap refuses that one.
func TestProgHandlerPrepareLoadClone(t *testing.T) {
	logBuf := make([]byte, 65536)
	var calls int
	prepare := func(_ *BpfProgram, opts *BpfProgLoadOpts, _ int64) error {
		calls++
		opts.ExpectedAttachType = BPF_XDP_DEVMAP
		opts.LogLevel, opts.LogBuf, opts.LogSize = 1, logBuf, uint32(len(logBuf))
		return nil
	}
	registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{ProgPrepareLoadFn: prepare})
	obj := openPhObject(t)
	if errno := prepareOrSkip(t, obj); errno != 0 {
		t.Fatalf("prepare: errno %d", errno)
	}
	p := findProgram(t, obj, phXdpProg)
	devmap := newDevmap(t)

	fd, err := cloneUntilEnd(t, p, nil)
	mustSucceed(t, "clone", err)
	if errno := devmapUpdateErrno(devmap, fd); errno != 0 {
		t.Errorf("devmap refused the clone the callback loaded for it: errno %d", errno)
	}
	if !bytes.Contains(logBuf, []byte(prProgLogMark)) {
		t.Errorf("clone log = %q, want the verifier's log in the callback's buffer", strings.TrimRight(string(logBuf), "\x00"))
	}

	fd, err = cloneUntilEnd(t, p, &BpfProgLoadOpts{ExpectedAttachType: BPF_XDP})
	mustSucceed(t, "clone with BPF_XDP", err)
	if errno := devmapUpdateErrno(devmap, fd); errno != int32(unix.EINVAL) {
		t.Errorf("devmap update of the BPF_XDP clone: errno %d, want EINVAL", errno)
	}
	if calls != 2 {
		t.Errorf("prepare callback ran %d times, want once per clone", calls)
	}
}

// TestProgHandlerPrepareLoadErrors checks two failed loads: a
// ProgPrepareLoadFn that leaves a count past the end of its fd array fails
// the object load with EINVAL before the system call, and one that fails
// fails BpfProgramLoad of a MANUAL program with its errno and libbpf's
// message under the bpf_program__load op.
func TestProgHandlerPrepareLoadErrors(t *testing.T) {
	short := func(_ *BpfProgram, opts *BpfProgLoadOpts, _ int64) error {
		opts.FdArray, opts.FdArrayCnt = nil, 4
		return nil
	}
	id := registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{ProgPrepareLoadFn: short})
	obj := openPhObject(t)
	mustSucceed(t, "set autoload", BpfProgramSetAutoload(findProgram(t, obj, phXdpProg), true))
	err := BpfObjectLoad(obj)
	skipIfNotPermitted(t, err)
	var e *Error
	if !errors.As(err, &e) || e.Op != "bpf_object__load" || e.Errno != unix.EINVAL || !strings.Contains(e.Log, "fd_array_cnt 4") {
		t.Errorf("load with a short fd array = %v, want EINVAL from bpf_object__load", err)
	}
	mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(id))

	r := &phRecorder{}
	registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{ProgPrepareLoadFn: r.prepareFail})
	obj = openPhObject(t)
	p := findProgram(t, obj, phXdpProg)
	mustSucceed(t, "set MANUAL", BpfProgramSetLoadStrategy(p, BPF_PROG_LOAD_STRATEGY_MANUAL))
	loadOrSkip(t, obj)
	err = BpfProgramLoad(p)
	if !errors.As(err, &e) || e.Op != "bpf_program__load" || e.Errno != unix.ERANGE ||
		e.Log != "prog 'handler_xdp': failed to prepare load attributes: -ERANGE" {
		t.Errorf("manual load = %v, want ERANGE from bpf_program__load with libbpf's message", err)
	}
}

// xdpPassPlus returns an XDP program of three instructions, r0 = 0,
// r0 += XDP_PASS and exit, longer than handler_xdp's two.
func xdpPassPlus() []byte {
	var insns []byte
	for _, insn := range []bpfInsn{
		{Code: bpfMovImm, Imm: 0},
		{Code: bpfALU64 | bpfSourceK, Imm: 2},
		{Code: bpfJMP | bpfExit},
	} {
		buf := make([]byte, bpfInsnLength)
		encodeBpfInsn(buf, insn)
		insns = append(insns, buf...)
	}
	return insns
}

// TestProgHandlerPrepareLoadRetype loads handler_xdp under a socket filter
// handler whose ProgPrepareLoadFn gives the program the XDP type and three
// instructions and asks for a log at level 1: the kernel gets the type and
// instructions the callback left, which the load reads after it, while the
// log level is the one the program had when the load started, 0, so the
// program's buffer stays empty after a successful load, as in libbpf.
func TestProgHandlerPrepareLoadRetype(t *testing.T) {
	prepare := func(p *BpfProgram, _ *BpfProgLoadOpts, _ int64) error {
		if err := BpfProgramSetType(p, BPF_PROG_TYPE_XDP); err != nil {
			return err
		}
		if err := BpfProgramSetInsns(p, xdpPassPlus()); err != nil {
			return err
		}
		return BpfProgramSetLogLevel(p, 1)
	}
	registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_SOCKET_FILTER, 0, &LibbpfProgHandlerOpts{ProgPrepareLoadFn: prepare})
	obj := openPhObject(t)
	p := findProgram(t, obj, phXdpProg)
	logBuf := make([]byte, 65536)
	mustSucceed(t, "set log buffer", BpfProgramSetLogBuf(p, logBuf, uintptr(len(logBuf))))
	mustSucceed(t, "set autoload", BpfProgramSetAutoload(p, true))
	loadOrSkip(t, obj)

	checkKernelProgType(t, p, BPF_PROG_TYPE_XDP)
	info, err := BpfProgramInfo(p)
	if err != nil {
		t.Fatalf("BpfProgramInfo: %v", err)
	}
	if got := info.XlatedProgLen / bpfInsnLength; got != 3 {
		t.Errorf("kernel has %d instructions, want the callback's 3", got)
	}
	if !bytes.Equal(logBuf, make([]byte, len(logBuf))) {
		t.Errorf("the load asked for the log at the callback's level: %q", strings.TrimRight(string(logBuf), "\x00"))
	}
}

// TestProgHandlerCloneErrors checks the clone's two failures after a
// ProgPrepareLoadFn: the callback's own error, with the bpf_program__clone
// op and no message, as libbpf prints none, and an fd array the callback
// leaves shorter than its count, EINVAL before the system call.
func TestProgHandlerCloneErrors(t *testing.T) {
	r := &phRecorder{}
	short := func(_ *BpfProgram, opts *BpfProgLoadOpts, _ int64) error {
		opts.FdArray, opts.FdArrayCnt = nil, 4
		return nil
	}
	for _, tt := range []struct {
		name    string
		prepare LibbpfProgPrepareLoadFn
		errno   unix.Errno
		log     string
	}{
		{"failing callback", r.prepareFail, unix.ERANGE, ""},
		{"short fd array", short, unix.EINVAL, "prog 'handler_xdp': fd_array_cnt 4 is past the end of the 0-descriptor array"},
	} {
		id := registerHandler(t, new(phXdpSec), BPF_PROG_TYPE_XDP, BPF_XDP, &LibbpfProgHandlerOpts{ProgPrepareLoadFn: tt.prepare})
		obj := openPhObject(t)
		if errno := prepareOrSkip(t, obj); errno != 0 {
			t.Fatalf("%s: prepare errno %d", tt.name, errno)
		}
		fd, err := cloneUntilEnd(t, findProgram(t, obj, phXdpProg), nil)
		var e *Error
		if fd != -1 || !errors.As(err, &e) || e.Op != "bpf_program__clone" || e.Errno != tt.errno || e.Log != tt.log {
			t.Errorf("%s: clone = %d, %v; want -1 and %v from bpf_program__clone with %q", tt.name, fd, err, tt.errno, tt.log)
		}
		mustSucceed(t, "unregister", LibbpfUnregisterProgHandler(id))
	}
}
